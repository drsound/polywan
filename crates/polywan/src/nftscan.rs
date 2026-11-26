//! Inspections of other software's nftables rules, best effort, from the
//! JSON listings of `nft` (SPEC.md FR-CT-1, FR-CT-6, FR-NAT-4,
//! FR-ROUTE-10, FR-FW-7): the rules of iptables-nft are included, those of
//! iptables-legacy are never seen (FR-FW-6). PolyWAN's own table is never
//! inspected here. Opaque `xt` statements of iptables-nft are not
//! interpreted, except the source NAT targets.

use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::Value;

use crate::model::Family;
use crate::nft::TABLE;
use crate::nftctl::{address, objects, place};

/// A rule of another table: where it is and its expressions.
struct Foreign<'a> {
    /// `FAMILY TABLE CHAIN`.
    place: String,
    expr: &'a [Value],
}

fn foreign(ruleset: &Value) -> Vec<Foreign<'_>> {
    objects(ruleset)
        .filter_map(|o| o.get("rule"))
        .filter(|r| !(r["family"] == "inet" && r["table"] == TABLE))
        .map(|r| Foreign {
            place: place(r, "chain"),
            expr: r.get("expr").and_then(Value::as_array).map_or(&[], Vec::as_slice),
        })
        .collect()
}

/// The places of the rules for which `found` holds, each once, in order.
fn places(ruleset: &Value, found: impl Fn(&Value) -> bool) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for r in foreign(ruleset) {
        if r.expr.iter().any(&found) && !v.contains(&r.place) {
            v.push(r.place);
        }
    }
    v
}

/// Chains of other tables with `notrack` (FR-CT-1).
pub fn notrack_chains(ruleset: &Value) -> Vec<String> {
    places(ruleset, |s| s.get("notrack").is_some())
}

/// The conntrack label bits of PolyWAN's range (63–127, INV-7) that rules
/// of other tables set, by chain (FR-CT-6).
pub fn label_writers(ruleset: &Value) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = Vec::new();
    for r in foreign(ruleset) {
        let mut bits: Vec<u8> = r
            .expr
            .iter()
            .filter_map(|s| s.get("mangle"))
            .filter(|m| m["key"]["ct"]["key"] == "label")
            .filter_map(|m| m["value"].as_u64())
            .filter_map(|b| u8::try_from(b).ok())
            .filter(|b| crate::nft::Label::new(*b).is_some())
            .collect();
        if bits.is_empty() {
            continue;
        }
        match v.iter_mut().find(|(p, _)| *p == r.place) {
            Some((_, b)) => b.append(&mut bits),
            None => v.push((r.place, bits)),
        }
    }
    for (_, b) in &mut v {
        b.sort_unstable();
        b.dedup();
    }
    v
}

/// Where the kernel's SIP helper may be assigned to forwarded traffic
/// (FR-UDP-5, design note 10 D10, PK10-D13): rules of other `ip`, `ip6` and
/// `inet` tables, in a base chain of the prerouting or forward hook or in
/// any regular chain (it may be jumped to), with a `ct helper set` naming
/// a helper object of type `"sip"` of their table (a map counts when one
/// of its values does; one PolyWAN cannot read counts when the table has
/// such an object). A rule is left out only when it matches input
/// interfaces by literal names none of which is a downlink.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SipHelpers {
    /// `FAMILY TABLE CHAIN handle N`.
    pub rules: Vec<String>,
    /// The families where a rule of iptables-nft has a `CT` target, whose
    /// options `nft` does not show: `iptables-nft-save` tells.
    pub xt_ct: std::collections::BTreeSet<Family>,
}

pub fn sip_helpers(ruleset: &Value, downlinks: &[String]) -> SipHelpers {
    fn key<'a>(o: &'a Value, name: &str) -> (&'a str, &'a str, &'a str) {
        let s = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("");
        (s("family"), s("table"), s(name))
    }
    let sip: Vec<(&str, &str, &str)> = objects(ruleset)
        .filter_map(|o| o.get("ct helper"))
        .filter(|h| h["type"] == "sip")
        .map(|h| key(h, "name"))
        .collect();
    let hooks: std::collections::BTreeMap<(&str, &str, &str), Option<&str>> = objects(ruleset)
        .filter_map(|o| o.get("chain"))
        .map(|c| (key(c, "name"), c["hook"].as_str()))
        .collect();
    let mut out = SipHelpers::default();
    for r in objects(ruleset).filter_map(|o| o.get("rule")) {
        let k @ (family, table, chain) = key(r, "chain");
        if !["ip", "ip6", "inet"].contains(&family) || (family == "inet" && table == TABLE) {
            continue;
        }
        let expr = r.get("expr").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
        if expr
            .iter()
            .any(|s| s["xt"]["type"] == "target" && s["xt"]["name"] == "CT")
        {
            match family {
                "ip" => out.xt_ct.insert(Family::V4),
                "ip6" => out.xt_ct.insert(Family::V6),
                _ => {
                    out.xt_ct.extend(Family::ALL);
                    true
                }
            };
        }
        if hooks
            .get(&k)
            .copied()
            .flatten()
            .is_some_and(|h| h != "prerouting" && h != "forward")
        {
            continue;
        }
        let named = |v: &Value| v.as_str().is_some_and(|n| sip.contains(&(family, table, n)));
        let assigns = expr.iter().filter_map(|s| s.get("ct helper")).any(|v| match v {
            Value::String(_) => named(v),
            _ => match v["map"]["data"]["set"].as_array() {
                Some(pairs) => pairs.iter().any(|p| p.get(1).is_some_and(named)),
                None => sip.iter().any(|(f, t, _)| *f == family && *t == table),
            },
        });
        // A wildcard or a named set (`@name`) is not understood: the rule
        // may apply (PK10-R9).
        fn literal(v: &Value) -> Option<&str> {
            v.as_str().filter(|n| !n.contains('*') && !n.starts_with('@'))
        }
        let elsewhere = expr.iter().filter_map(|s| s.get("match")).any(|m| {
            let names: Option<Vec<&str>> = match &m["right"] {
                Value::String(_) => literal(&m["right"]).map(|n| vec![n]),
                v => v["set"].as_array().and_then(|a| a.iter().map(literal).collect()),
            };
            m["left"]["meta"]["key"] == "iifname"
                && (m["op"] == "==" || m["op"] == "in")
                && names.is_some_and(|n| !n.iter().any(|i| downlinks.iter().any(|d| d == i)))
        });
        if assigns && !elsewhere {
            out.rules.push(crate::doc::printable(
                &format!("{family} {table} {chain} handle {}", r["handle"].as_u64().unwrap_or(0)),
                RULE_TEXT,
            ));
        }
    }
    out
}

/// The rules of `iptables-nft-save -t raw` (or `ip6tables-nft-save`)
/// output that may assign the SIP helper to forwarded traffic (FR-UDP-5):
/// `-j CT --helper sip` in `PREROUTING` or a user chain, unless `-i` names
/// a literal interface that is not a downlink; with each listing's family.
pub fn iptables_sip(saved: &[(Family, String)], downlinks: &[String]) -> Vec<(Family, String)> {
    saved
        .iter()
        .flat_map(|(f, text)| logical_lines(text).into_iter().map(move |l| (*f, l)))
        .filter(|(_, l)| {
            // The free-text values are no options (PK10-R20), nor is any
            // quoted argument (Mythos L12: a string match's "-i").
            let q = quoted_arguments(l);
            let mut t: Vec<String> = Vec::new();
            let mut i = 0;
            while i < q.len() {
                let (a, quoted) = &q[i];
                if ["--comment", "--log-prefix", "--nflog-prefix"].contains(&a.as_str()) && !quoted {
                    i += 2;
                    continue;
                }
                t.push(if *quoted { format!("\"{a}") } else { a.clone() });
                i += 1;
            }
            let has = |a: &str, b: &str| t.windows(2).any(|w| w[0] == a && w[1] == b);
            let elsewhere = t
                .iter()
                .position(|w| w == "-i")
                .filter(|i| *i == 0 || t[i - 1] != "!")
                .and_then(|i| t.get(i + 1))
                .is_some_and(|n| !n.ends_with('+') && !downlinks.iter().any(|d| d == n));
            t.first().is_some_and(|a| a == "-A")
                && t.get(1).is_none_or(|c| c != "OUTPUT")
                && has("-j", "CT")
                && has("--helper", "sip")
                && !elsewhere
        })
        .map(|(f, l)| (f, crate::doc::printable(&l, RULE_TEXT)))
        .collect()
}

/// The arguments of an `iptables-save` line: a quoted argument (a
/// comment's text) is one, its backslash escapes undone (PK10-R17).
pub(crate) fn arguments(line: &str) -> Vec<String> {
    quoted_arguments(line).into_iter().map(|(a, _)| a).collect()
}

/// [`arguments`], each with whether any of it was quoted: a quoted
/// argument is free text, never an option (Mythos L12: a comment `"-i"`).
pub(crate) fn quoted_arguments(line: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let (mut arg, mut quoted, mut started) = (String::new(), false, false);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => arg.extend(chars.next()),
            '"' => (quoted, started) = (!quoted, true),
            c if c.is_whitespace() && !quoted => {
                if started || !arg.is_empty() {
                    out.push((std::mem::take(&mut arg), started));
                    started = false;
                }
            }
            c => arg.push(c),
        }
    }
    if started || !arg.is_empty() {
        out.push((arg, started));
    }
    out
}

/// Whether a save's text ends inside a quoted argument (Mythos L12).
pub(crate) fn quote_left_open(text: &str) -> bool {
    let mut open = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if open => {
                chars.next();
            }
            '"' => open = !open,
            _ => {}
        }
    }
    open
}

/// The lines of a save, a line whose quote is still open at its end joined
/// with the next ones (a comment holding a line break): no part of a rule
/// reads as a line of its own (Mythos L12).
pub(crate) fn logical_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = false;
    // The physical lines of the logical line still open.
    let mut joined: Vec<&str> = Vec::new();
    for l in text.lines() {
        match out.last_mut() {
            Some(last) if open => {
                last.push(' ');
                last.push_str(l);
                joined.push(l);
            }
            _ => {
                out.push(l.to_owned());
                joined = vec![l];
            }
        }
        let mut chars = l.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' if open => {
                    chars.next();
                }
                '"' => open = !open,
                _ => {}
            }
        }
    }
    // A quote still open at the end joins no line: they are read one by
    // one, so that no rule hides in another's text (Codex).
    if open && joined.len() > 1 {
        out.pop();
        out.extend(joined.into_iter().map(str::to_owned));
    }
    out
}

/// The bytes of other software's rule text a finding shows, made
/// printable: names and comments may hold control characters.
const RULE_TEXT: usize = 1024;

/// Who writes conntrack label bit `bit` (FR-MARK-4's clear, PK10-D16),
/// in every table, PolyWAN's own included.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BitWriters {
    /// Chains with a rule that sets the bit.
    pub chains: Vec<String>,
    /// Chains with a label write PolyWAN cannot resolve (a name, a map,
    /// iptables-nft's `connlabel`), which may set it.
    pub unresolved: Vec<String>,
}

pub fn bit_writers(ruleset: &Value, bit: u8) -> BitWriters {
    let mut w = BitWriters::default();
    let rules = objects(ruleset).filter_map(|o| o.get("rule"));
    for r in rules {
        let place = place(r, "chain");
        let expr = r.get("expr").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
        for s in expr {
            let label = s.get("mangle").filter(|m| m["key"]["ct"]["key"] == "label");
            let xt = s
                .get("xt")
                .and_then(|x| x["name"].as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("connlabel"));
            let into = match (label.map(|m| m["value"].as_u64()), xt) {
                (Some(Some(b)), _) if b == u64::from(bit) => &mut w.chains,
                (Some(Some(_)), _) => continue,
                (Some(None), _) | (None, true) => &mut w.unresolved,
                (None, false) => continue,
            };
            if !into.contains(&place) {
                into.push(place.clone());
            }
        }
    }
    w
}

/// What an expression gives each bit of a mark it is written to: `keep`,
/// the bit is the mark's own; `zero` and `one`, a known constant (an
/// abstract evaluation over the operations nft lists).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bits {
    keep: u32,
    zero: u32,
    one: u32,
}

impl Bits {
    const UNKNOWN: Bits = Bits {
        keep: 0,
        zero: 0,
        one: 0,
    };

    fn constant(c: u32) -> Bits {
        Bits {
            keep: 0,
            zero: !c,
            one: c,
        }
    }
}

/// The bits of `e` written to the mark `target` (`{"meta":{"key":"mark"}}`
/// or `{"ct":{"key":"mark"}}`).
fn bits(e: &Value, target: &Value) -> Bits {
    if e == target {
        return Bits {
            keep: u32::MAX,
            zero: 0,
            one: 0,
        };
    }
    if let Some(c) = e.as_u64() {
        return u32::try_from(c).map_or(Bits::UNKNOWN, Bits::constant);
    }
    let pair = |op: &str| {
        e.get(op).and_then(Value::as_array).and_then(|a| match a.as_slice() {
            [l, r] => Some((bits(l, target), bits(r, target))),
            _ => None,
        })
    };
    if let Some((a, b)) = pair("&") {
        return Bits {
            keep: (a.keep & b.one) | (b.keep & a.one) | (a.keep & b.keep),
            zero: a.zero | b.zero,
            one: a.one & b.one,
        };
    }
    if let Some((a, b)) = pair("|") {
        return Bits {
            keep: (a.keep & b.zero) | (b.keep & a.zero) | (a.keep & b.keep),
            zero: a.zero & b.zero,
            one: a.one | b.one,
        };
    }
    if let Some((a, b)) = pair("^") {
        return Bits {
            keep: (a.keep & b.zero) | (b.keep & a.zero),
            zero: (a.zero & b.zero) | (a.one & b.one),
            one: (a.one & b.zero) | (a.zero & b.one),
        };
    }
    Bits::UNKNOWN
}

/// Rules of other tables that write the packet or the conntrack mark
/// without preserving PolyWAN's field `field` (FR-ROUTE-10, best effort):
/// by chain, with `packet` or `conntrack`. A write that keeps every bit of
/// the field, such as Tailscale's copies of its own byte, is not one.
pub fn mark_writers(ruleset: &Value, field: u32) -> Vec<(String, &'static str)> {
    let mut v = Vec::new();
    for r in foreign(ruleset) {
        for m in r.expr.iter().filter_map(|s| s.get("mangle")) {
            let (what, target) = if m["key"]["meta"]["key"] == "mark" {
                ("packet", serde_json::json!({"meta": {"key": "mark"}}))
            } else if m["key"]["ct"]["key"] == "mark" {
                ("conntrack", serde_json::json!({"ct": {"key": "mark"}}))
            } else {
                continue;
            };
            let entry = (r.place.clone(), what);
            if bits(&m["value"], &target).keep & field != field && !v.contains(&entry) {
                v.push(entry);
            }
        }
    }
    v
}

/// Which interfaces a source NAT rule applies to, from its output interface
/// matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatOn {
    /// It matches no output interface: every interface.
    Every,
    /// The configured uplinks its output interface match names.
    Uplinks(Vec<String>),
}

fn names(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Object(o) => o
            .get("set")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether a listed interface name matches `name`, a trailing `*` being a
/// prefix.
pub(crate) fn matches_name(listed: &str, name: &str) -> bool {
    match listed.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => listed == name,
    }
}

/// An address interval, with its family (`true` for IPv4).
type Interval = (bool, u128, u128);

fn interval_of(n: &IpNet) -> Interval {
    let (first, last) = crate::nftctl::interval(n);
    (matches!(n, IpNet::V4(_)), first, last)
}

/// The source intervals a rule's `ip saddr`/`ip6 saddr` matches restrict it
/// to, `None` when it has no such positive match.
fn sources(expr: &[Value]) -> Option<Vec<Interval>> {
    fn intervals(v: &Value) -> Vec<Interval> {
        if let Some((a, f)) = address(v) {
            return vec![(f, a, a)];
        }
        if let Some(p) = v.get("prefix") {
            let net = p["addr"]
                .as_str()
                .and_then(|a| a.parse::<IpAddr>().ok())
                .zip(p["len"].as_u64().and_then(|l| u8::try_from(l).ok()))
                .and_then(|(a, l)| IpNet::new(a, l).ok());
            return net.map(|n| interval_of(&n.trunc())).into_iter().collect();
        }
        if let Some([a, b]) = v.get("range").and_then(Value::as_array).map(Vec::as_slice) {
            return match (address(a), address(b)) {
                (Some((a, f)), Some((b, g))) if f == g => vec![(f, a, b)],
                _ => Vec::new(),
            };
        }
        v.get("set")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(intervals)
            .collect()
    }
    let found: Vec<Interval> = expr
        .iter()
        .filter_map(|s| s.get("match"))
        .filter(|m| matches!(m["op"].as_str(), Some("==" | "in")))
        .filter(|m| {
            matches!(m["left"]["payload"]["protocol"].as_str(), Some("ip" | "ip6"))
                && m["left"]["payload"]["field"] == "saddr"
        })
        .flat_map(|m| intervals(&m["right"]))
        .collect();
    (!found.is_empty()).then_some(found)
}

/// What a source NAT rule translates to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatKind {
    /// `masquerade` (any port range): the output interface's address.
    Masquerade,
    /// `snat`: a single address when the rule gives one, else `None`
    /// (ranges, maps, iptables' `SNAT`).
    Snat(Option<IpAddr>),
}

/// A source NAT rule of another table that can translate the traffic
/// PolyWAN translates or routes on an uplink ([`source_nat`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceNat {
    /// `FAMILY TABLE CHAIN`.
    pub place: String,
    pub on: NatOn,
    pub kind: NatKind,
    /// The families it can translate, IPv4 first.
    pub families: Vec<Family>,
    /// The source networks it matches, as written; `None` for every
    /// source.
    pub sources: Option<Vec<String>>,
}

/// Source NAT rules of other tables that can translate the traffic PolyWAN
/// translates or routes (FR-NAT-2, FR-NAT-4, best effort, the owner's
/// scope): rules with `masquerade`, `snat` or the iptables-nft targets
/// `MASQUERADE`/`SNAT` that match traffic leaving through one of `uplinks`
/// (by output interface, or none), in rule order. A rule restricted to
/// source networks reports only when one overlaps `downlinks`, the networks
/// of the downlinks (a container engine's or a hypervisor's bridge does
/// only when it is declared); without known downlink networks it reports.
/// A rule for marked traffic with neither a source nor an output interface
/// (Tailscale's) is left out.
pub fn source_nat(ruleset: &Value, uplinks: &[&str], downlinks: &[IpNet]) -> Vec<SourceNat> {
    let downlinks: Vec<Interval> = downlinks.iter().map(|n| interval_of(&n.trunc())).collect();
    let mut v = Vec::new();
    for r in foreign(ruleset) {
        let Some(kind) = r.expr.iter().find_map(nat_kind) else {
            continue;
        };
        let matches = || r.expr.iter().filter_map(|s| s.get("match"));
        let src = sources(r.expr);
        // From a downlink.
        if let Some(src) = &src
            && !downlinks.is_empty()
            && !src
                .iter()
                .any(|(f, a, b)| downlinks.iter().any(|(g, c, d)| f == g && a <= d && c <= b))
        {
            continue;
        }
        // Through an uplink.
        let oif: Vec<&Value> = matches()
            .filter(|m| matches!(m["left"]["meta"]["key"].as_str(), Some("oifname" | "oif")))
            .collect();
        let listed = |positive: bool| -> Vec<String> {
            oif.iter()
                .filter(|m| matches!(m["op"].as_str(), Some("==" | "in")) == positive)
                .flat_map(|m| names(&m["right"]))
                .collect()
        };
        let (named, excluded) = (listed(true), listed(false));
        let positive = oif.iter().any(|m| matches!(m["op"].as_str(), Some("==" | "in")));
        if oif.is_empty() && src.is_none() {
            let marked = matches().any(|m| {
                let l = &m["left"];
                [
                    &l["meta"]["key"],
                    &l["ct"]["key"],
                    &l["&"][0]["meta"]["key"],
                    &l["&"][0]["ct"]["key"],
                ]
                .iter()
                .any(|k| **k == "mark")
            });
            if marked {
                continue;
            }
        }
        let hit: Vec<String> = uplinks
            .iter()
            .filter(|u| !positive || named.iter().any(|n| matches_name(n, u)))
            .filter(|u| !excluded.iter().any(|n| matches_name(n, u)))
            .map(|u| (*u).to_owned())
            .collect();
        let on = if hit.is_empty() {
            continue;
        } else if !positive && hit.len() == uplinks.len() {
            NatOn::Every
        } else {
            NatOn::Uplinks(hit)
        };
        let families = nat_families(r.place.split(' ').next().unwrap_or(""), src.as_deref(), r.expr);
        v.push(SourceNat {
            place: r.place,
            on,
            kind,
            families,
            sources: src.map(|s| s.iter().map(interval_text).collect()),
        });
    }
    v
}

/// The translation of a NAT statement.
fn nat_kind(s: &Value) -> Option<NatKind> {
    if s.get("masquerade").is_some() {
        return Some(NatKind::Masquerade);
    }
    if let Some(n) = s.get("snat") {
        let addr = n["addr"].as_str().and_then(|a| a.parse::<IpAddr>().ok());
        return Some(NatKind::Snat(addr));
    }
    let x = s.get("xt").filter(|x| x["type"] == "target")?;
    match x["name"].as_str()? {
        "MASQUERADE" => Some(NatKind::Masquerade),
        "SNAT" => Some(NatKind::Snat(None)),
        _ => None,
    }
}

/// The families a NAT rule of a table of `family` can translate: the
/// table's for `ip` and `ip6`; else both, narrowed by every family
/// constraint of the rule (`meta nfproto`, any match on an IPv4 or IPv6
/// header field, whatever its operator, the `snat` statement's family) and
/// by its positive source networks' families (PK11B-T25). Contradictory
/// constraints leave none (the rule matches nothing).
fn nat_families(family: &str, src: Option<&[Interval]>, expr: &[Value]) -> Vec<Family> {
    match family {
        "ip" => return vec![Family::V4],
        "ip6" => return vec![Family::V6],
        _ => {}
    }
    let of = |s: &str| match s {
        "ip" | "ipv4" => Some(Family::V4),
        "ip6" | "ipv6" => Some(Family::V6),
        _ => None,
    };
    let mut f = vec![Family::V4, Family::V6];
    let mut keep = |g: Family| f.retain(|x| *x == g);
    for s in expr {
        if let Some(m) = s.get("match") {
            if let Some(g) = m["left"]["payload"]["protocol"].as_str().and_then(of) {
                keep(g);
            }
            if m["left"]["meta"]["key"] == "nfproto"
                && matches!(m["op"].as_str(), Some("==" | "in"))
                && let Some(g) = m["right"].as_str().and_then(of)
            {
                keep(g);
            }
        }
        if let Some(g) = s.get("snat").and_then(|n| n["family"].as_str()).and_then(of) {
            keep(g);
        }
    }
    if let Some(src) = src {
        let listed: Vec<Family> = src
            .iter()
            .map(|(v4, ..)| if *v4 { Family::V4 } else { Family::V6 })
            .collect();
        f.retain(|g| listed.contains(g));
    }
    f
}

/// An interval as a user reads it: an address, a prefix, or a range.
fn interval_text(&(v4, a, b): &Interval) -> String {
    let addr = |x: u128| -> IpAddr {
        if v4 {
            IpAddr::V4(std::net::Ipv4Addr::from(u32::try_from(x).unwrap_or(u32::MAX)))
        } else {
            IpAddr::V6(std::net::Ipv6Addr::from(x))
        }
    };
    if a == b {
        return addr(a).to_string();
    }
    let bits: u32 = if v4 { 32 } else { 128 };
    let span = b - a;
    if span.checked_add(1).is_some_and(|n| n.is_power_of_two() && a % n == 0) {
        let len = bits - (span + 1).trailing_zeros();
        return format!("{}/{len}", addr(a));
    }
    if span == u128::MAX && a == 0 {
        return format!("{}/0", addr(a));
    }
    format!("{}-{}", addr(a), addr(b))
}

/// A base chain of another table on the forward hook with policy `drop`
/// (FR-FW-7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropChain {
    pub family: String,
    pub table: String,
    pub chain: String,
}

impl DropChain {
    /// Whether its packets include `family`'s.
    pub fn covers(&self, family: Family) -> bool {
        match self.family.as_str() {
            "inet" => true,
            "ip" => family == Family::V4,
            "ip6" => family == Family::V6,
            _ => false,
        }
    }

    /// As a sentence names it: `the FORWARD chain of table filter`, the
    /// family left out for `ip` as iptables users know the table.
    pub fn describe(&self) -> String {
        let table = if self.family == "ip" {
            self.table.clone()
        } else {
            format!("{} {}", self.family, self.table)
        };
        format!("the {} chain of table {table}", self.chain)
    }
}

/// The listings of the chains (`nft -j list chains`) that FR-FW-7's
/// finding reads: the forward-hook base chains with policy `drop`, and
/// whether Docker's chains exist, per family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardChains {
    pub drop: Vec<DropChain>,
    /// Docker's `DOCKER-USER` or `DOCKER` chain in table `ip filter`
    /// (IPv4) and `ip6 filter` (IPv6).
    pub docker: Vec<Family>,
}

pub fn forward_chains(chains: &Value) -> ForwardChains {
    let mut f = ForwardChains::default();
    for c in objects(chains).filter_map(|o| o.get("chain")) {
        let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let (family, table, name) = (s("family"), s("table"), s("name"));
        if table == TABLE && family == "inet" {
            continue;
        }
        if c["hook"] == "forward" && c["policy"] == "drop" {
            f.drop.push(DropChain {
                family: family.clone(),
                table: table.clone(),
                chain: name.clone(),
            });
        }
        if table == "filter" && matches!(name.as_str(), "DOCKER-USER" | "DOCKER") {
            let fam = match family.as_str() {
                "ip" => Some(Family::V4),
                "ip6" => Some(Family::V6),
                _ => None,
            };
            if let Some(fam) = fam
                && !f.docker.contains(&fam)
            {
                f.docker.push(fam);
            }
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(rules: &[(&str, &str)]) -> Value {
        let objs: Vec<String> = rules
            .iter()
            .map(|(table, expr)| {
                let (family, table) = table.split_once(' ').unwrap();
                format!(r#"{{"rule":{{"family":"{family}","table":"{table}","chain":"c","expr":{expr}}}}}"#)
            })
            .collect();
        serde_json::from_str(&format!(r#"{{"nftables":[{}]}}"#, objs.join(","))).unwrap()
    }

    #[test]
    fn notrack_of_other_tables_is_found() {
        let r = rules(&[
            ("inet raw", r#"[{"notrack":null}]"#),
            ("inet polywan", r#"[{"notrack":null}]"#),
        ]);
        assert_eq!(notrack_chains(&r), ["inet raw c"]);
    }

    /// FR-UDP-5 over the listing of `nft -j list ruleset` (nft 1.1.7, cur):
    /// a SIP helper object named by a rule, by a map, in a jumped-to
    /// chain, behind a named interface set; an FTP helper, an output chain and a rule limited to other
    /// interfaces are left out; iptables-nft's `CT` target asks for
    /// `iptables-nft-save`.
    #[test]
    fn sip_helper_assignments_are_found() {
        let listing = r#"{"nftables": [
{"table": {"family": "inet", "name": "t", "handle": 1}},
{"chain": {"family": "inet", "table": "t", "name": "pre", "handle": 1, "type": "filter", "hook": "prerouting", "prio": 0, "policy": "accept"}},
{"chain": {"family": "inet", "table": "t", "name": "sub", "handle": 2}},
{"chain": {"family": "inet", "table": "t", "name": "out", "handle": 3, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
{"ct helper": {"family": "inet", "name": "sip-5060", "table": "t", "handle": 3, "type": "sip", "protocol": "udp", "l3proto": "inet"}},
{"ct helper": {"family": "inet", "name": "ftp-21", "table": "t", "handle": 4, "type": "ftp", "protocol": "tcp", "l3proto": "inet"}},
{"rule": {"family": "inet", "table": "t", "chain": "pre", "handle": 5, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lan"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 5060}}, {"ct helper": "sip-5060"}]}},
{"rule": {"family": "inet", "table": "t", "chain": "pre", "handle": 7, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 5061}}, {"ct helper": {"map": {"key": {"payload": {"protocol": "udp", "field": "dport"}}, "data": {"set": [[5061, "sip-5060"]]}}}}]}},
{"rule": {"family": "inet", "table": "t", "chain": "pre", "handle": 8, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wan0"}}, {"ct helper": "sip-5060"}]}},
{"rule": {"family": "inet", "table": "t", "chain": "pre", "handle": 9, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lan*"}}, {"ct helper": "sip-5060"}]}},
{"rule": {"family": "inet", "table": "t", "chain": "pre", "handle": 13, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "@lan_interfaces"}}, {"ct helper": "sip-5060"}]}},
{"rule": {"family": "inet", "table": "t", "chain": "pre", "handle": 11, "expr": [{"ct helper": "ftp-21"}]}},
{"rule": {"family": "inet", "table": "t", "chain": "sub", "handle": 10, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": {"set": ["lan", "wan0"]}}}, {"ct helper": "sip-5060"}]}},
{"rule": {"family": "inet", "table": "t", "chain": "out", "handle": 12, "expr": [{"ct helper": "sip-5060"}]}},
{"rule": {"family": "ip", "table": "raw", "chain": "PREROUTING", "handle": 2, "expr": [{"xt": {"type": "target", "name": "CT"}}]}}
]}"#;
        let found = sip_helpers(&serde_json::from_str(listing).unwrap(), &["lan".to_owned()]);
        assert_eq!(
            found.rules,
            [
                "inet t pre handle 5",
                "inet t pre handle 7",
                "inet t pre handle 9",
                "inet t pre handle 13",
                "inet t sub handle 10"
            ]
        );
        assert_eq!(found.xt_ct, [Family::V4].into(), "the CT target's family only");
        let saved = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:voip - [0:0]\n\
-A PREROUTING -i lan -p udp -m udp --dport 5060 -j CT --helper sip\n\
-A PREROUTING -i wan0 -p udp -m udp --dport 5060 -j CT --helper sip\n\
-A PREROUTING ! -i wan0 -p udp -j CT --helper sip\n\
-A PREROUTING -i la+ -j CT --helper sip\n\
-A PREROUTING -p udp -m comment --comment \"use -i wan0 \\\"later\\\"\" -j CT --helper sip\n\
-A PREROUTING -m comment --comment \"-i\" -j CT --helper sip\n\
-A PREROUTING -m string --string \"-i\" --algo bm -j CT --helper sip\n\
-A PREROUTING -m comment --comment \"two\n\
-A lines\" -j CT --helper sip\n\
-A PREROUTING -p tcp -j CT --helper ftp\n\
-A voip -j CT --helper sip\n\
-A OUTPUT -j CT --helper sip\nCOMMIT\n";
        let found = iptables_sip(&[(Family::V6, saved.to_owned())], &["lan".to_owned()]);
        assert!(found.iter().all(|(f, _)| *f == Family::V6), "the listing's family");
        assert_eq!(
            found.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>(),
            [
                "-A PREROUTING -i lan -p udp -m udp --dport 5060 -j CT --helper sip",
                "-A PREROUTING ! -i wan0 -p udp -j CT --helper sip",
                "-A PREROUTING -i la+ -j CT --helper sip",
                "-A PREROUTING -p udp -m comment --comment \"use -i wan0 \\\"later\\\"\" -j CT --helper sip",
                "-A PREROUTING -m comment --comment \"-i\" -j CT --helper sip",
                "-A PREROUTING -m string --string \"-i\" --algo bm -j CT --helper sip",
                "-A PREROUTING -m comment --comment \"two -A lines\" -j CT --helper sip",
                "-A voip -j CT --helper sip"
            ]
        );
    }

    /// Mythos L12: a quote left open at the end joins no line.
    #[test]
    fn an_open_quote_at_the_end_joins_no_line() {
        assert_eq!(
            logical_lines("-A a -m comment --comment \"x\n-A b -j CT --helper sip\nCOMMIT"),
            ["-A a -m comment --comment \"x", "-A b -j CT --helper sip", "COMMIT"]
        );
        assert_eq!(logical_lines("-A a \"x\ny\"\nCOMMIT"), ["-A a \"x y\"", "COMMIT"]);
        assert!(quote_left_open("-A a \"x\nCOMMIT\n"));
        assert!(quote_left_open("-A a \"x\\\"\n"));
        assert!(!quote_left_open("-A a \"x \\\" y\"\nCOMMIT\n"));
    }

    /// FR-CT-6: label writes of PolyWAN's range, never PolyWAN's own.
    #[test]
    fn label_writers_in_polywans_range() {
        let r = rules(&[
            (
                "inet fw",
                r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":12}},{"mangle":{"key":{"ct":{"key":"label"}},"value":70}}]"#,
            ),
            ("inet fw", r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":63}}]"#),
            ("ip other", r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":62}}]"#),
            (
                "inet polywan",
                r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":65}}]"#,
            ),
        ]);
        assert_eq!(label_writers(&r), [("inet fw c".to_owned(), vec![63, 70])]);
    }

    /// FR-MARK-4's clear: writers of one bit in every table, PolyWAN's
    /// included; unresolved writes may be any bit.
    #[test]
    fn writers_of_one_bit_in_every_table() {
        let r = rules(&[
            (
                "inet polywan",
                r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":64}},{"mangle":{"key":{"ct":{"key":"label"}},"value":67}}]"#,
            ),
            (
                "inet fw",
                r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":"vpn"}}]"#,
            ),
            ("ip raw", r#"[{"xt":{"type":"match","name":"connlabel"}}]"#),
            ("ip other", r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":68}}]"#),
        ]);
        assert_eq!(
            bit_writers(&r, 67),
            BitWriters {
                chains: vec!["inet polywan c".to_owned()],
                unresolved: vec!["inet fw c".to_owned(), "ip raw c".to_owned()],
            }
        );
        assert!(bit_writers(&r, 69).chains.is_empty());
    }

    /// FR-ROUTE-10: a write that preserves the field is no writer, as nft
    /// lists it (the AND operand folded with the value, S2).
    #[test]
    fn mark_writers_that_do_not_preserve_the_field() {
        let field = 0xff00_0000;
        let w = |expr: &str| mark_writers(&rules(&[("inet t", expr)]), field);
        let set = |key: &str, value: &str| format!(r#"[{{"mangle":{{"key":{{{key}}},"value":{value}}}}}]"#);
        let meta = r#""meta":{"key":"mark"}"#;
        let ct = r#""ct":{"key":"mark"}"#;
        // A constant, a copy of the other mark, a masked copy: written.
        assert_eq!(w(&set(meta, "1")), [("inet t c".to_owned(), "packet")]);
        assert_eq!(
            w(&set(ct, r#"{"meta":{"key":"mark"}}"#)),
            [("inet t c".to_owned(), "conntrack")]
        );
        assert_eq!(w(&set(meta, r#"{"&":[{"ct":{"key":"mark"}},16711680]}"#)).len(), 1);
        // Tailscale's shapes: its byte set, restored or saved, the rest kept.
        assert!(
            w(&set(
                meta,
                r#"{"|":[{"&":[{"meta":{"key":"mark"}},4278255615]},262144]}"#
            ))
            .is_empty()
        );
        assert!(
            w(&set(
                meta,
                r#"{"|":[{"&":[{"meta":{"key":"mark"}},4278255615]},{"&":[{"ct":{"key":"mark"}},16711680]}]}"#
            ))
            .is_empty()
        );
        assert!(w(&set(ct, r#"{"^":[{"&":[{"ct":{"key":"mark"}},4294901760]},4660]}"#)).is_empty());
        // A write of a value inside the field, even with the folded mask.
        assert_eq!(
            w(&set(
                meta,
                r#"{"|":[{"&":[{"meta":{"key":"mark"}},33554431]},16777216]}"#
            ))
            .len(),
            1
        );
        // PolyWAN's own table is never inspected.
        assert!(mark_writers(&rules(&[("inet polywan", &set(meta, "1"))]), field).is_empty());
    }

    /// FR-NAT-4: only rules that can translate traffic leaving an uplink.
    #[test]
    fn source_nat_on_uplink_interfaces() {
        let oif = |op: &str, right: &str| {
            format!(r#"{{"match":{{"op":"{op}","left":{{"meta":{{"key":"oifname"}}}},"right":{right}}}}}"#)
        };
        let addr = |field: &str, a: &str| {
            format!(
                r#"{{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"{field}"}}}},"right":{a}}}}}"#
            )
        };
        let masq = r#"{"xt":{"type":"target","name":"MASQUERADE"}}"#;
        let lan = r#"{"prefix":{"addr":"192.168.1.0","len":24}}"#;
        let docker = r#"{"prefix":{"addr":"172.17.0.0","len":16}}"#;
        let r = rules(&[
            ("ip nat", &format!("[{},{masq}]", addr("saddr", lan))),
            // The LAN leaving everything but the LAN: the conflict.
            (
                "ip lan",
                &format!("[{},{},{masq}]", addr("saddr", lan), oif("!=", r#""lan""#)),
            ),
            // Docker's bridge and hairpin rules, Tailscale's marked traffic.
            (
                "ip docker",
                &format!("[{},{},{masq}]", addr("saddr", docker), oif("!=", r#""docker0""#)),
            ),
            (
                "ip hairpin",
                &format!(
                    "[{},{},{masq}]",
                    addr("saddr", r#""172.17.0.2""#),
                    addr("daddr", r#""172.17.0.2""#)
                ),
            ),
            (
                "inet ts",
                r#"[{"match":{"op":"==","left":{"&":[{"meta":{"key":"mark"}},16711680]},"right":262144}},{"masquerade":null}]"#,
            ),
            // firewalld: every interface but the loopback.
            (
                "inet firewalld",
                &format!(r#"[{},{{"masquerade":null}}]"#, oif("!=", r#""lo""#)),
            ),
            (
                "ip named",
                &format!(r#"[{},{{"snat":{{"addr":"192.0.2.1"}}}}]"#, oif("==", r#""wana""#)),
            ),
            (
                "ip many",
                &format!(r#"[{},{{"masquerade":null}}]"#, oif("==", r#"{"set":["lan2","wan*"]}"#)),
            ),
            (
                "ip other",
                &format!(r#"[{},{{"masquerade":null}}]"#, oif("==", r#""lan2""#)),
            ),
            (
                "ip notwan",
                &format!(r#"[{},{{"masquerade":null}}]"#, oif("!=", r#""wana""#)),
            ),
            // An explicit uplink and LAN flows, whatever the destination.
            (
                "ip flows",
                &format!(
                    "[{},{},{},{masq}]",
                    oif("==", r#""wanb""#),
                    addr("saddr", lan),
                    addr("daddr", r#"{"prefix":{"addr":"203.0.113.0","len":24}}"#)
                ),
            ),
            // An uplink named beside a mark (PK6-R18); a range across the
            // LAN (R19); a set less an exclusion (R20).
            (
                "inet marked",
                &format!(
                    r#"[{},{{"match":{{"op":"==","left":{{"meta":{{"key":"mark"}}}},"right":1}}}},{{"masquerade":null}}]"#,
                    oif("==", r#""wana""#)
                ),
            ),
            (
                "ip range",
                &format!(
                    "[{},{masq}]",
                    addr("saddr", r#"{"range":["192.168.0.1","192.168.1.254"]}"#)
                ),
            ),
            (
                "ip less",
                &format!(
                    r#"[{},{},{{"masquerade":null}}]"#,
                    oif("==", r#"{"set":["wana","wanb"]}"#),
                    oif("!=", r#""wana""#)
                ),
            ),
            ("inet polywan", r#"[{"masquerade":null}]"#),
        ]);
        let downlinks: Vec<IpNet> = vec!["192.168.1.0/24".parse().unwrap()];
        let found: Vec<(String, NatOn)> = source_nat(&r, &["wana", "wanb"], &downlinks)
            .into_iter()
            .map(|s| (s.place, s.on))
            .collect();
        let place = |p: &str| format!("{p} c");
        assert_eq!(
            found,
            [
                (place("ip nat"), NatOn::Every),
                (place("ip lan"), NatOn::Every),
                (place("inet firewalld"), NatOn::Every),
                (place("ip named"), NatOn::Uplinks(vec!["wana".into()])),
                (place("ip many"), NatOn::Uplinks(vec!["wana".into(), "wanb".into()])),
                (place("ip notwan"), NatOn::Uplinks(vec!["wanb".into()])),
                (place("ip flows"), NatOn::Uplinks(vec!["wanb".into()])),
                (place("inet marked"), NatOn::Uplinks(vec!["wana".into()])),
                (place("ip range"), NatOn::Every),
                (place("ip less"), NatOn::Uplinks(vec!["wanb".into()])),
            ]
        );
        // Without known downlink networks, source-restricted rules report.
        assert!(
            source_nat(&r, &["wana", "wanb"], &[])
                .iter()
                .any(|s| s.place == place("ip docker"))
        );
        // An administrator's table named polywan in another family is
        // inspected (PK6-R8).
        assert_eq!(
            source_nat(&rules(&[("ip polywan", r#"[{"masquerade":null}]"#)]), &["wana"], &[]).len(),
            1
        );
    }

    /// PK11B-T25: an inet rule's family from its constraints.
    #[test]
    fn nat_families_follow_the_rules_constraints() {
        let e = |j: &str| -> Vec<Value> { serde_json::from_str(j).unwrap() };
        let both = vec![Family::V4, Family::V6];
        assert_eq!(nat_families("inet", None, &e(r#"[{"masquerade":null}]"#)), both);
        assert_eq!(
            nat_families(
                "inet",
                None,
                &e(r#"[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"masquerade":null}]"#)
            ),
            [Family::V4]
        );
        assert_eq!(
            nat_families(
                "inet",
                None,
                &e(
                    r#"[{"match":{"op":"!=","left":{"payload":{"protocol":"ip6","field":"daddr"}},"right":"fd00::1"}},{"masquerade":null}]"#
                )
            ),
            [Family::V6],
            "a negative IPv6 match"
        );
        assert_eq!(
            nat_families(
                "inet",
                None,
                &e(
                    r#"[{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"10.0.0.1"}},{"masquerade":null}]"#
                )
            ),
            [Family::V4],
            "a negative source match"
        );
        assert_eq!(
            nat_families("inet", None, &e(r#"[{"snat":{"family":"ip6","addr":"2001:db8::1"}}]"#)),
            [Family::V6]
        );
        assert_eq!(nat_families("ip", None, &e(r#"[{"masquerade":null}]"#)), [Family::V4]);
        assert!(
            nat_families(
                "inet",
                None,
                &e(r#"[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"snat":{"family":"ip6","addr":"2001:db8::1"}}]"#)
            )
            .is_empty(),
            "contradictory"
        );
    }

    #[test]
    fn forward_drop_chains_and_docker() {
        let c: Value = serde_json::from_str(
            r#"{"nftables":[{"metainfo":{}},
            {"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","prio":0,"policy":"drop"}},
            {"chain":{"family":"ip","table":"filter","name":"DOCKER-USER"}},
            {"chain":{"family":"inet","table":"fw","name":"fwd","type":"filter","hook":"forward","prio":0,"policy":"accept"}},
            {"chain":{"family":"ip6","table":"filter","name":"FORWARD","type":"filter","hook":"forward","prio":0,"policy":"drop"}}]}"#,
        )
        .unwrap();
        let f = forward_chains(&c);
        assert_eq!(f.drop.len(), 2);
        assert!(f.drop[0].covers(Family::V4) && !f.drop[0].covers(Family::V6));
        assert_eq!(f.drop[0].describe(), "the FORWARD chain of table filter");
        assert_eq!(f.drop[1].describe(), "the FORWARD chain of table ip6 filter");
        assert_eq!(f.docker, [Family::V4]);
    }
}
