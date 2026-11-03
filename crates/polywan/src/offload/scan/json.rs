//! The JSON listing of `nft` translated into the scanner's chains: every
//! table but PolyWAN's own; the named sets and verdict maps the rules
//! reference, from their own listings; iptables-nft's opaque `xt`
//! expressions from the aligned lines of `iptables-nft-save` where their
//! options matter (design note 11, "11b session 7"), or from the kernel's
//! dump of the rules of a table it could not list ([`super::xt`]).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::save;
use super::{
    Base, Chain, Cond, Families, Found, Hook, Kind, Names, Protos, Rule, Source, Stmt, Verdict, Vmap, VmapKey,
};
use crate::netlink::nftables::{TableXt, Xt};

/// A condition or a statement.
#[derive(Debug, PartialEq)]
pub(super) enum Item {
    C(Cond),
    S(Stmt),
}

/// A named set's metadata and elements.
#[derive(Default)]
struct Set {
    /// `dynamic` or `timeout`: its contents change with traffic.
    changing: bool,
    ifname: bool,
    /// Elements read from its own listing: keys, and verdicts for a map.
    elems: Option<Vec<(Vec<String>, Option<Verdict>)>>,
}

type SetKey = (String, String, String);

fn objects(listing: &Value) -> impl Iterator<Item = &Value> {
    listing.get("nftables").and_then(Value::as_array).into_iter().flatten()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn ours(o: &Value) -> bool {
    s(o, "family") == "inet" && s(o, "table") == crate::nft::TABLE
}

/// The strings of a value: a string, an array, an anonymous set, a `|`.
fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(x) => vec![x.clone()],
        Value::Number(n) => vec![n.to_string()],
        Value::Array(a) => a.iter().flat_map(strings).collect(),
        Value::Object(o) => o.get("set").or_else(|| o.get("|")).map(strings).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// What `nft -j` must list besides the ruleset: the named verdict maps and
/// interface-name sets of other tables, and the iptables-nft tables whose
/// `xt` expressions need their options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// (family, table, name, is a map).
    pub sets: Vec<(String, String, String, bool)>,
    /// (family `ip` or `ip6`, table).
    pub saves: BTreeSet<(String, String)>,
}

pub fn wanted(ruleset: &Value) -> Wanted {
    let mut w = Wanted::default();
    // Only the maps and sets a rule references where their elements decide
    // a path: a vmap's data, an interface match (Codex PK11B-T47).
    let mut kinds: BTreeMap<SetKey, bool> = BTreeMap::new();
    for o in objects(ruleset) {
        if let Some(m) = o.get("map").filter(|m| !ours(m))
            && s(m, "map") == "verdict"
        {
            kinds.insert((s(m, "family").into(), s(m, "table").into(), s(m, "name").into()), true);
        } else if let Some(x) = o.get("set").filter(|x| !ours(x))
            && strings(&x["type"]).iter().any(|t| t == "ifname")
        {
            kinds.insert(
                (s(x, "family").into(), s(x, "table").into(), s(x, "name").into()),
                false,
            );
        }
    }
    let mut referenced: BTreeSet<SetKey> = BTreeSet::new();
    for r in objects(ruleset).filter_map(|o| o.get("rule")).filter(|r| !ours(r)) {
        let (family, table) = (s(r, "family"), s(r, "table"));
        for e in r["expr"].as_array().into_iter().flatten() {
            let name = e["vmap"]["data"].as_str().or_else(|| {
                let m = &e["match"];
                matches!(
                    m["left"]["meta"]["key"].as_str(),
                    Some("iifname" | "oifname" | "iif" | "oif" | "ibrname" | "obrname")
                )
                .then(|| m["right"].as_str())
                .flatten()
            });
            if let Some(n) = name.and_then(|n| n.strip_prefix('@')) {
                referenced.insert((family.into(), table.into(), n.into()));
            }
            if let Some(x) = e.get("xt")
                && matches!(family, "ip" | "ip6")
                && xt_needs_options(s(x, "type") == "target", s(x, "name"))
            {
                w.saves.insert((family.into(), table.into()));
            }
        }
    }
    for k in referenced {
        if let Some(map) = kinds.get(&k) {
            w.sets.push((k.0, k.1, k.2, *map));
        }
    }
    w
}

fn families(f: &str) -> Families {
    match f {
        "ip" => Families::V4,
        "ip6" => Families::V6,
        "inet" | "netdev" => Families::Both,
        "bridge" => Families::Bridge,
        _ => Families::None,
    }
}

fn hook(h: &str) -> Hook {
    match h {
        "ingress" => Hook::Ingress,
        "prerouting" => Hook::Prerouting,
        "input" => Hook::Input,
        "forward" => Hook::Forward,
        "output" => Hook::Output,
        "postrouting" => Hook::Postrouting,
        _ => Hook::Other,
    }
}

fn verdict(v: &Value) -> Option<Verdict> {
    let o = v.as_object()?;
    let (k, x) = o.iter().next()?;
    Some(match k.as_str() {
        "accept" => Verdict::Accept,
        "drop" | "reject" => Verdict::Drop,
        "continue" => Verdict::Continue,
        "return" => Verdict::Return,
        "jump" => Verdict::Jump(s(x, "target").into()),
        "goto" => Verdict::Goto(s(x, "target").into()),
        _ => return None,
    })
}

/// The scanner's chains of a ruleset listing; the options of iptables-nft's
/// `xt` expressions from `saved`, else, for a table it could not list,
/// from the kernel's dump of its rules (`kernel`, owner 2026-11-03).
pub fn chains(
    ruleset: &Value,
    listings: &[Value],
    saved: &[(String, String, Result<String, String>)],
    kernel: &[(String, String, Result<TableXt, String>)],
) -> (Vec<Chain>, Vec<Found>) {
    let mut sets: BTreeMap<SetKey, Set> = BTreeMap::new();
    for o in objects(ruleset) {
        if let Some(x) = o.get("set").or_else(|| o.get("map")).filter(|x| !ours(x)) {
            let flags = strings(&x["flags"]);
            sets.insert(
                (s(x, "family").into(), s(x, "table").into(), s(x, "name").into()),
                Set {
                    changing: flags.iter().any(|f| f == "dynamic" || f == "timeout"),
                    ifname: strings(&x["type"]).iter().any(|t| t == "ifname"),
                    elems: None,
                },
            );
        }
    }
    for o in listings.iter().flat_map(objects) {
        if let Some(x) = o.get("set").or_else(|| o.get("map")) {
            let key = (s(x, "family").into(), s(x, "table").into(), s(x, "name").into());
            let elems = x["elem"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| {
                    // An element with options is `{"elem": {"val": …}}`.
                    let e = e.get("elem").map_or(e, |e| &e["val"]);
                    match e.as_array().map(Vec::as_slice) {
                        Some([k, v]) if o.get("map").is_some() => (strings(k), verdict(v)),
                        _ => (strings(e), None),
                    }
                })
                .collect();
            if let Some(set) = sets.get_mut(&key) {
                set.elems = Some(elems);
            }
        }
    }
    let saved: BTreeMap<(String, String), BTreeMap<String, Vec<save::Line>>> = saved
        .iter()
        .filter_map(|(f, t, r)| r.as_ref().ok().map(|text| ((f.clone(), t.clone()), save::parse(text))))
        .filter_map(|(k, mut tables)| tables.remove(&k.1).map(|t| (k, t.chains)))
        .collect();
    let kernel: BTreeMap<(String, String), &TableXt> = kernel
        .iter()
        .filter_map(|(f, t, r)| r.as_ref().ok().map(|x| ((f.clone(), t.clone()), x)))
        .collect();
    let mut out: Vec<Chain> = Vec::new();
    let mut at: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut raw: Vec<Vec<&Value>> = Vec::new();
    for o in objects(ruleset) {
        if let Some(c) = o.get("chain").filter(|c| !ours(c)) {
            let base = c.get("hook").and_then(Value::as_str).map(|h| Base {
                hook: hook(h),
                priority: c["prio"].as_i64().map_or(0, |p| {
                    i32::try_from(p).unwrap_or(if p < 0 { i32::MIN } else { i32::MAX })
                }),
                kind: match s(c, "type") {
                    "nat" => Kind::Nat,
                    "route" => Kind::Route,
                    _ => Kind::Filter,
                },
                devices: c.get("dev").map(strings),
                policy_drop: s(c, "policy") == "drop",
            });
            let key = (
                s(c, "family").to_owned(),
                s(c, "table").to_owned(),
                s(c, "name").to_owned(),
            );
            at.insert(key.clone(), out.len());
            out.push(Chain {
                place: format!("{} {} {}", key.0, key.1, key.2),
                table: (key.0.clone(), key.1.clone()),
                name: key.2,
                families: families(s(c, "family")),
                base,
                rules: Vec::new(),
                source: Source::Nft,
            });
            raw.push(Vec::new());
        }
    }
    for o in objects(ruleset) {
        if let Some(r) = o.get("rule").filter(|r| !ours(r))
            && let Some(i) = at.get(&(s(r, "family").into(), s(r, "table").into(), s(r, "chain").into()))
        {
            raw[*i].push(r);
        }
    }
    for (i, rules) in raw.into_iter().enumerate() {
        let (family, table) = out[i].table.clone();
        let saved_table = saved.get(&(family.clone(), table.clone()));
        let lines = saved_table
            .and_then(|t| t.get(&out[i].name))
            .filter(|lines| aligned(&rules, lines));
        // The kernel's dump only for a table not saved at all.
        let dumped = kernel
            .get(&(family.clone(), table.clone()))
            .filter(|_| saved_table.is_none());
        let ctx = Ctx {
            family: &family,
            table: &table,
            sets: &sets,
        };
        let name = out[i].name.clone();
        out[i].rules = rules
            .iter()
            .enumerate()
            .map(|(n, r)| {
                let options = match (lines, dumped) {
                    (Some(l), _) => Options::Line(&l[n]),
                    (None, Some(d)) => r["handle"]
                        .as_u64()
                        .and_then(|h| d.get(&(name.clone(), h)))
                        .filter(|x| same_xt(r, x))
                        .map_or(Options::None, |x| Options::Kernel(x)),
                    (None, None) => Options::None,
                };
                ctx.rule(r, options)
            })
            .collect();
    }
    (out, Vec::new())
}

/// Where the options of a rule's `xt` expressions come from.
#[derive(Clone, Copy)]
enum Options<'a> {
    /// Its saved line.
    Line(&'a save::Line),
    /// The kernel's `xt` expressions of the rule, in order.
    Kernel(&'a [Xt]),
    None,
}

/// Whether the kernel's `xt` expressions of a rule are those of its
/// listing, in order: (match or target, name) of each (a rule replaced in
/// place keeps its handle).
fn same_xt(r: &Value, kernel: &[Xt]) -> bool {
    let listed: Vec<(bool, &str)> = r["expr"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e.get("xt"))
        .map(|x| (s(x, "type") == "target", s(x, "name")))
        .collect();
    listed.len() == kernel.len()
        && listed
            .iter()
            .zip(kernel)
            .all(|(l, k)| *l == (k.target, k.name.as_str()))
}

/// Whether a chain's rules and its saved lines correspond one to one: the
/// same count, and each pair agrees on what both show (literal interface
/// matches and the verdict).
fn aligned(rules: &[&Value], lines: &[save::Line]) -> bool {
    rules.len() == lines.len()
        && rules.iter().zip(lines).all(|(r, l)| {
            let expr = r["expr"].as_array().map_or(&[][..], Vec::as_slice);
            let mut ifs: Vec<(char, String, bool)> = expr
                .iter()
                .filter_map(|e| e.get("match"))
                .filter_map(|m| {
                    let side = match m["left"]["meta"]["key"].as_str()? {
                        "iifname" => 'i',
                        "oifname" => 'o',
                        _ => return None,
                    };
                    let name = m["right"].as_str()?.replace('*', "+");
                    Some((side, name, m["op"] == "!="))
                })
                .collect();
            ifs.sort();
            let mut theirs = l.interfaces();
            theirs.sort();
            // The verdict where the listing shows one iptables writes as such.
            let j = |t: &str| Some(("-j".to_owned(), t.to_owned()));
            let v = expr.iter().rev().find_map(|e| {
                let (k, x) = e.as_object()?.iter().next()?;
                match k.as_str() {
                    "accept" => j("ACCEPT"),
                    "drop" => j("DROP"),
                    "reject" => j("REJECT"),
                    "return" => j("RETURN"),
                    "jump" => j(s(x, "target")),
                    "goto" => Some(("-g".to_owned(), s(x, "target").to_owned())),
                    "xt" if x["type"] == "target" => j(s(x, "name")),
                    _ => None,
                }
            });
            let (jump, target) = l.verdict();
            ifs == theirs && v.is_none_or(|(j, t)| j == jump && (t == target || t == save::real_name(true, &target)))
        })
}

/// Whether an `xt` expression's meaning depends on its options.
fn xt_needs_options(target: bool, name: &str) -> bool {
    if target {
        matches!(name, "CONNMARK" | "CT" | "MARK")
    } else {
        matches!(name, "conntrack" | "state" | "mark" | "tcp" | "rt")
    }
}

/// The meaning of an `xt` expression known by its name alone, `None` when
/// its options decide.
pub(super) fn xt_by_name(target: bool, name: &str) -> Option<Item> {
    use Item::{C, S};
    if xt_needs_options(target, name) {
        return None;
    }
    Some(if target {
        match name {
            "REJECT" => S(Stmt::Verdict(Verdict::Drop)),
            "CHECKSUM" => S(Stmt::Checksum),
            "LOG" | "NFLOG" | "ULOG" | "TRACE" | "AUDIT" => S(Stmt::Observe),
            "MASQUERADE" | "SNAT" | "DNAT" | "REDIRECT" | "NETMAP" | "NOTRACK" => S(Stmt::Harmless),
            "NFQUEUE" | "QUEUE" => S(Stmt::Queue),
            "TCPMSS" => S(Stmt::Mss),
            "DSCP" | "TOS" => S(Stmt::Rewrite("rewrites DSCP")),
            "TTL" | "HL" => S(Stmt::Rewrite("rewrites the TTL")),
            "CLASSIFY" => S(Stmt::Rewrite("sets the packet priority")),
            "ECN" => S(Stmt::Rewrite("rewrites ECN")),
            "TCPOPTSTRIP" => S(Stmt::Rewrite("removes TCP options")),
            "SET" => S(Stmt::Rewrite("updates a set from traffic")),
            "HMARK" => S(Stmt::MarkWrite {
                copy: false,
                value: None,
            }),
            other => S(Stmt::Unknown(format!("the iptables target {other}"))),
        }
    } else {
        match name {
            "addrtype" | "multiport" | "iprange" | "mac" | "pkttype" | "physdev" | "helper" | "policy" | "devgroup"
            | "realm" | "rpfilter" | "socket" | "owner" | "cgroup" | "comment" | "nfacct" | "ipvs" | "esp" | "ah"
            | "connmark" | "conntrack_zone" => C(Cond::Selector),
            "udp" => C(Cond::Proto(Protos { tcp: false, udp: true })),
            "icmp" | "icmp6" | "sctp" | "dccp" => C(Cond::Proto(Protos { tcp: false, udp: false })),
            "limit" | "hashlimit" | "quota" => C(Cond::PerPacket("a rate limit or quota")),
            "connlimit" => C(Cond::PerPacket("a connection count")),
            "connbytes" => C(Cond::PerPacket("a connection's byte or packet count")),
            "length" => C(Cond::PerPacket("the packet length")),
            "time" => C(Cond::PerPacket("the time of day")),
            "string" | "u32" => C(Cond::PerPacket("the packet payload")),
            "recent" | "statistic" | "cpu" => C(Cond::PerPacket("state that changes with traffic")),
            "tcpmss" => C(Cond::PerPacket("the TCP MSS option")),
            "dscp" | "tos" | "ecn" => C(Cond::PerPacket("DSCP or ECN")),
            "ttl" | "hl" => C(Cond::PerPacket("the TTL")),
            "frag" | "hbh" | "dst" | "mh" | "ipv6header" => C(Cond::PerPacket("IPv6 extension headers")),
            other => C(Cond::Unknown(format!("the iptables match {other}"))),
        }
    })
}

struct Ctx<'a> {
    family: &'a str,
    table: &'a str,
    sets: &'a BTreeMap<SetKey, Set>,
}

impl Ctx<'_> {
    fn set(&self, name: &str) -> Option<&Set> {
        self.sets
            .get(&(self.family.to_owned(), self.table.to_owned(), name.to_owned()))
    }

    fn rule(&self, r: &Value, options: Options) -> Rule {
        let mut rule = Rule {
            text: format!("handle {}", r["handle"]),
            ..Rule::default()
        };
        let mut used: BTreeMap<(bool, String), usize> = BTreeMap::new();
        // The position among the rule's `xt` expressions.
        let mut position = 0;
        for e in r["expr"].as_array().into_iter().flatten() {
            let items = match e.get("xt") {
                Some(x) => {
                    let target = s(x, "type") == "target";
                    let name = s(x, "name");
                    position += 1;
                    match xt_by_name(target, name) {
                        Some(i) => vec![i],
                        None => {
                            // The n-th module of that name in the line.
                            let n = used.entry((target, name.to_owned())).or_insert(0);
                            let found = match options {
                                Options::Line(l) => l.module(target, name, *n),
                                Options::Kernel(k) => save::kernel_module(&k[position - 1]),
                                Options::None => None,
                            };
                            *n += 1;
                            found.unwrap_or_else(|| {
                                let what = format!(
                                    "iptables-nft's {name} {}, whose options PolyWAN could not read",
                                    if target { "target" } else { "match" }
                                );
                                // An unread target is an unknown effect (a
                                // possible mark writer, PK11B-T44).
                                vec![if target {
                                    Item::S(Stmt::Unknown(what))
                                } else {
                                    Item::C(Cond::Unknown(what))
                                }]
                            })
                        }
                    }
                }
                None => self.statement(e),
            };
            for i in items {
                match i {
                    Item::C(c) => rule.conds.push(c),
                    Item::S(s) => rule.stmts.push(s),
                }
            }
        }
        rule
    }

    fn statement(&self, e: &Value) -> Vec<Item> {
        use Item::S;
        let Some((k, v)) = e.as_object().and_then(|o| o.iter().next()) else {
            return vec![Item::C(Cond::Unknown("an empty expression".into()))];
        };
        if let Some(v) = verdict(e) {
            return vec![S(Stmt::Verdict(v))];
        }
        // A set statement with a limit or quota inside acts on some packets.
        if matches!(k.as_str(), "set" | "map" | "meter")
            && v.get("stmt").and_then(Value::as_array).is_some_and(|s| !s.is_empty())
        {
            return vec![
                Item::C(Cond::PerPacket("a rate limit or quota per address")),
                S(Stmt::Rewrite("updates a set from traffic")),
            ];
        }
        vec![S(match k.as_str() {
            "match" => return self.condition(v),
            "counter" | "log" | "last" | "comment" => Stmt::Observe,
            "notrack" | "ct helper" | "flow" | "snat" | "dnat" | "masquerade" | "redirect" => Stmt::Harmless,
            "limit" => Stmt::Limit { named: v.is_string() },
            "quota" | "ct count" => Stmt::Quota,
            "mangle" => mangle(&v["key"], &v["value"]),
            "queue" => Stmt::Queue,
            "set" | "map" | "meter" => Stmt::Rewrite("updates a set from traffic"),
            "reset" => Stmt::Rewrite("removes TCP options"),
            "vmap" => {
                // A map that changes with traffic, or keyed by what differs
                // between packets, acts on some packets (PK11B-T39).
                let changing = v["data"]
                    .as_str()
                    .and_then(|n| n.strip_prefix('@'))
                    .and_then(|n| self.set(n))
                    .is_some_and(|s| s.changing);
                let mut items = vec![S(Stmt::Vmap(self.vmap(v)))];
                match generic(&v["key"]) {
                    c @ (Cond::PerPacket(_) | Cond::Unknown(_)) => items.push(Item::C(c)),
                    _ if changing => items.push(Item::C(Cond::PerPacket("a map that changes with traffic"))),
                    _ => {}
                }
                return items;
            }
            other => Stmt::Unknown(format!("the statement {other}")),
        })]
    }

    fn vmap(&self, v: &Value) -> Vmap {
        let key = match (v["key"]["meta"]["key"].as_str(), v["key"]["ct"]["key"].as_str()) {
            (Some("iifname" | "iif"), _) => VmapKey::Iif,
            (Some("oifname" | "oif"), _) => VmapKey::Oif,
            (_, Some("state")) => VmapKey::State,
            _ => VmapKey::Other,
        };
        let entries = match &v["data"] {
            Value::String(n) => n
                .strip_prefix('@')
                .and_then(|n| self.set(n))
                .and_then(|s| s.elems.as_ref())
                .map(|e| e.iter().filter_map(|(k, v)| Some((k.clone(), v.clone()?))).collect()),
            d => d["set"].as_array().map(|a| {
                a.iter()
                    .filter_map(|e| match e.as_array().map(Vec::as_slice) {
                        Some([k, v]) => Some((strings(k), verdict(v)?)),
                        _ => None,
                    })
                    .collect()
            }),
        };
        // Keys that are interface indices are no names (PK11B-T51).
        let numeric = entries.as_ref().is_some_and(|e: &Vec<(Vec<String>, Verdict)>| {
            e.iter().flat_map(|(k, _)| k).any(|k| k.parse::<u32>().is_ok())
        });
        let key = match key {
            VmapKey::Iif | VmapKey::Oif if numeric => VmapKey::Other,
            k => k,
        };
        Vmap { key, entries }
    }

    /// Names of an interface match's right side; an interface index (a
    /// number) is not a name (PK11B-T41).
    fn names(&self, right: &Value, negated: bool) -> Names {
        let indices = right.is_number() || right["set"].as_array().is_some_and(|a| a.iter().any(Value::is_number));
        if indices {
            return Names {
                names: Vec::new(),
                negated,
                unknown: true,
            };
        }
        if let Some(n) = right.as_str().and_then(|r| r.strip_prefix('@')) {
            return match self.set(n).and_then(|s| s.elems.as_ref()) {
                Some(e) => Names::of(e.iter().flat_map(|(k, _)| k.clone()).collect(), negated),
                None => Names {
                    names: Vec::new(),
                    negated,
                    unknown: true,
                },
            };
        }
        Names::of(strings(right), negated)
    }

    fn condition(&self, m: &Value) -> Vec<Item> {
        let op = m["op"].as_str().unwrap_or("==");
        let neg = op == "!=";
        let (left, right) = (&m["left"], &m["right"]);
        // A named set's values are read only for interface names: other
        // keys compared with one are unknown values, never an impossible
        // match (PK11B-T41).
        let named = right.as_str().is_some_and(|r| r.starts_with('@'));
        let plain = matches!(op, "==" | "!=" | "in");
        let typed = plain && !named;
        let mut out = Vec::new();
        // A lookup in a set whose contents change with traffic.
        if let Some(n) = right.as_str().and_then(|r| r.strip_prefix('@')) {
            match self.set(n) {
                Some(set) if set.changing => {
                    return vec![Item::C(Cond::PerPacket("a set that changes with traffic"))];
                }
                Some(set) if set.ifname || set.elems.is_some() => {}
                Some(_) => {}
                None => return vec![Item::C(Cond::Unknown(format!("the set @{n}")))],
            }
        }
        let c = if let Some(k) = left["meta"]["key"].as_str() {
            match k {
                "iifname" | "iif" if plain => Cond::Iif(self.names(right, neg)),
                "oifname" | "oif" if plain => Cond::Oif(self.names(right, neg)),
                "ibrname" if plain => Cond::BrIn(self.names(right, neg)),
                "obrname" if plain => Cond::BrOut(self.names(right, neg)),
                "mark" => match right.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    Some(value) if typed => Cond::Mark {
                        value,
                        mask: u32::MAX,
                        negated: neg,
                    },
                    _ => Cond::Selector,
                },
                "nfproto" if typed => family(&strings(right), neg),
                "l4proto" if typed => protos(&strings(right), neg),
                "length" => Cond::PerPacket("the packet length"),
                "priority" => Cond::PerPacket("the packet priority"),
                "cpu" | "random" => Cond::PerPacket("state that changes with traffic"),
                "time" | "day" | "hour" => Cond::PerPacket("the time of day"),
                "iifname" | "iif" | "oifname" | "oif" | "ibrname" | "obrname" | "nfproto" | "l4proto" | "protocol"
                | "pkttype" | "iiftype" | "oiftype" | "iifgroup" | "oifgroup" | "iifkind" | "oifkind" | "skuid"
                | "skgid" | "rtclassid" | "secpath" | "ipsec" | "sdif" | "sdifname" | "cgroup" | "secmark"
                | "nftrace" | "broute" | "ibrvproto" | "ibrpvid" | "ibriport" | "obriport" => Cond::Selector,
                other => Cond::Unknown(format!("meta {other}")),
            }
        } else if let Some(p) = left.get("payload") {
            return payload(p, right, if named { "lookup" } else { op });
        } else if left["exthdr"]["name"] == "rt" && left["exthdr"]["field"] == "type" {
            // `rt type 0`: RH0 only, IPv6 only (owner, 2026-11-03).
            out.push(Item::C(Cond::Family { v4: false, v6: true }));
            if op == "==" && right.as_u64() == Some(0) {
                Cond::Rh0
            } else {
                Cond::PerPacket("IPv6 extension headers")
            }
        } else if let Some(k) = left["ct"]["key"].as_str() {
            match k {
                "state" if typed => {
                    let states = strings(right);
                    let has = |s: &str| states.iter().any(|x| x == s);
                    Cond::State {
                        established: has("established") != neg,
                        invalid: has("invalid") != neg,
                    }
                }
                "l3proto" if typed => family(&strings(right), neg),
                "protocol" if typed => protos(&strings(right), neg),
                "bytes" | "packets" | "avgpkt" => Cond::PerPacket("a connection's byte or packet count"),
                "expiration" => Cond::PerPacket("a connection's remaining lifetime"),
                "state" | "l3proto" | "protocol" | "mark" | "status" | "direction" | "helper" | "zone" | "label"
                | "saddr" | "daddr" | "proto-src" | "proto-dst" | "id" | "ip saddr" | "ip daddr" | "ip6 saddr"
                | "ip6 daddr" => Cond::Selector,
                other => Cond::Unknown(format!("ct {other}")),
            }
        } else if let Some([inner, mask]) = left.get("&").and_then(Value::as_array).map(Vec::as_slice) {
            if inner["meta"]["key"] == "mark" {
                match (
                    right.as_u64().and_then(|v| u32::try_from(v).ok()),
                    mask.as_u64().and_then(|v| u32::try_from(v).ok()),
                ) {
                    (Some(value), Some(mask)) if plain => Cond::Mark {
                        value,
                        mask,
                        negated: neg,
                    },
                    _ => Cond::Selector,
                }
            } else if inner["payload"]["protocol"] == "tcp" && inner["payload"]["field"] == "flags" {
                out.push(Item::C(Cond::Proto(Protos { tcp: true, udp: false })));
                let m = strings(mask);
                let values = flag_values(right);
                let all_syn = !values.is_empty() && values.iter().all(|v| v.iter().any(|f| f == "syn"));
                if op == "==" && m.iter().any(|f| f == "syn") && all_syn {
                    Cond::Syn
                } else {
                    Cond::PerPacket("TCP flags")
                }
            } else {
                generic(inner)
            }
        } else {
            generic(left)
        };
        out.push(Item::C(c));
        out
    }
}

/// The flag combinations a TCP-flags value matches: one per element of an
/// anonymous set, each the flags it combines.
fn flag_values(v: &Value) -> Vec<Vec<String>> {
    match v.get("set").and_then(Value::as_array) {
        Some(a) => a.iter().map(strings).collect(),
        None => vec![strings(v)],
    }
}

fn family(names: &[String], neg: bool) -> Cond {
    let v4 = names.iter().any(|n| n == "ipv4" || n == "ip" || n == "2");
    let v6 = names.iter().any(|n| n == "ipv6" || n == "ip6" || n == "10");
    Cond::Family {
        v4: v4 != neg,
        v6: v6 != neg,
    }
}

fn protos(names: &[String], neg: bool) -> Cond {
    let tcp = names.iter().any(|n| n == "tcp" || n == "6");
    let udp = names.iter().any(|n| n == "udp" || n == "17");
    Cond::Proto(Protos {
        tcp: tcp != neg,
        udp: udp != neg,
    })
}

fn payload(p: &Value, right: &Value, op: &str) -> Vec<Item> {
    use Item::C;
    // `lookup`: compared with a named set, whose values are not read.
    let plain = matches!(op, "==" | "!=" | "in");
    let neg = op == "!=";
    if p.get("base").is_some() {
        return vec![C(Cond::PerPacket("raw packet payload"))];
    }
    let field = s(p, "field");
    let mut v = Vec::new();
    // The protocol a header match implies, whatever the operator.
    match s(p, "protocol") {
        "ip" => v.push(C(Cond::Family { v4: true, v6: false })),
        "ip6" => v.push(C(Cond::Family { v4: false, v6: true })),
        "tcp" => v.push(C(Cond::Proto(Protos { tcp: true, udp: false }))),
        "udp" => v.push(C(Cond::Proto(Protos { tcp: false, udp: true }))),
        "th" | "ether" | "vlan" | "arp" => {}
        _ => v.push(C(Cond::Proto(Protos { tcp: false, udp: false }))),
    }
    let c = match (s(p, "protocol"), field) {
        ("ip", "protocol") | ("ip6", "nexthdr") if plain => protos(&strings(right), neg),
        ("udp", "dport") if op == "==" && right.as_u64() == Some(68) => Cond::DhcpClient,
        ("ip", "saddr" | "daddr" | "protocol" | "version")
        | ("ip6", "saddr" | "daddr" | "nexthdr" | "version" | "flowlabel")
        | ("tcp" | "udp" | "th", "sport" | "dport")
        | ("ether" | "vlan" | "arp", _) => Cond::Selector,
        ("ip", "length") | ("ip6", "length") | ("udp", "length") => Cond::PerPacket("the packet length"),
        ("ip" | "ip6", "dscp" | "ecn" | "tos") => Cond::PerPacket("DSCP or ECN"),
        ("ip", "ttl") | ("ip6", "hoplimit") => Cond::PerPacket("the TTL"),
        ("tcp", "flags") => {
            let syn = match op {
                "in" => strings(right) == ["syn"],
                "==" => {
                    let values = flag_values(right);
                    !values.is_empty() && values.iter().all(|v| v.iter().any(|f| f == "syn"))
                }
                _ => false,
            };
            if syn { Cond::Syn } else { Cond::PerPacket("TCP flags") }
        }
        (_, _) => Cond::PerPacket("packet header fields"),
    };
    v.push(C(c));
    v
}

/// The class of a generic expression, from its leaves (PK11B-T42):
/// constant over a connection, per packet, or unknown. A `fib` lookup is a
/// selector: other than the reverse-path checks FR-OFL-7 exempts, its
/// answer changes only with routes and rules, whose changes retire every
/// accelerated connection (FR-OFL-5), with a TOS (`offload_foreign_routing`)
/// or with a packet mark written per packet (`offload_mark_write`).
fn generic(e: &Value) -> Cond {
    let Some((k, v)) = e.as_object().and_then(|o| o.iter().next()) else {
        return Cond::Selector;
    };
    let worst = |parts: Vec<Cond>| {
        parts
            .iter()
            .find(|c| matches!(c, Cond::Unknown(_)))
            .or_else(|| parts.iter().find(|c| matches!(c, Cond::PerPacket(_))))
            .cloned()
            .unwrap_or(Cond::Selector)
    };
    match k.as_str() {
        "payload" => {
            if v.get("base").is_some() {
                return Cond::PerPacket("raw packet payload");
            }
            match (s(v, "protocol"), s(v, "field")) {
                ("ip", "saddr" | "daddr" | "protocol" | "version")
                | ("ip6", "saddr" | "daddr" | "nexthdr" | "version" | "flowlabel")
                | ("tcp" | "udp" | "th", "sport" | "dport")
                | ("ether" | "vlan" | "arp", _) => Cond::Selector,
                _ => Cond::PerPacket("packet header fields"),
            }
        }
        "meta" => match s(v, "key") {
            "length" | "priority" | "cpu" | "random" | "time" | "day" | "hour" => {
                Cond::PerPacket("fields that differ between packets")
            }
            _ => Cond::Selector,
        },
        "ct" => match s(v, "key") {
            "bytes" | "packets" | "avgpkt" | "expiration" => Cond::PerPacket("a connection's counters"),
            _ => Cond::Selector,
        },
        "fib" | "rt" | "socket" | "osf" | "ipsec" | "symhash" => Cond::Selector,
        "jhash" => generic(&v["expr"]),
        "numgen" => Cond::PerPacket("state that changes with traffic"),
        "tcp option" | "exthdr" | "ip option" | "sctp chunk" | "dccp option" => {
            Cond::PerPacket("packet header options")
        }
        "concat" | "&" | "|" | "^" | "<<" | ">>" => worst(v.as_array().into_iter().flatten().map(generic).collect()),
        "map" => worst(vec![generic(&v["key"])]),
        _ if v.is_null() || v.is_number() || v.is_string() => Cond::Selector,
        other => Cond::Unknown(other.to_owned()),
    }
}

fn mangle(key: &Value, value: &Value) -> Stmt {
    let literal = value.as_u64().and_then(|v| u32::try_from(v).ok());
    let copy_of = |k: &str, w: &str| {
        value[k]["key"] == w
            || value["&"]
                .as_array()
                .and_then(|a| a.first())
                .is_some_and(|x| x[k]["key"] == w)
    };
    if let Some(k) = key["meta"]["key"].as_str() {
        return match k {
            "mark" => Stmt::MarkWrite {
                copy: copy_of("ct", "mark"),
                value: literal,
            },
            "priority" => Stmt::Rewrite("sets the packet priority"),
            "nftrace" => Stmt::Observe,
            "pkttype" => Stmt::Rewrite("rewrites the packet type"),
            other => Stmt::Unknown(format!("meta {other} set")),
        };
    }
    if let Some(k) = key["ct"]["key"].as_str() {
        return match k {
            "mark" => Stmt::CtMarkWrite {
                copy: copy_of("meta", "mark"),
                value: literal,
            },
            "zone" => Stmt::Zone(literal),
            other => Stmt::Unknown(format!("ct {other} set")),
        };
    }
    if key["tcp option"]["name"] == "maxseg" {
        return Stmt::Mss;
    }
    match (key["payload"]["protocol"].as_str(), key["payload"]["field"].as_str()) {
        (Some("ip" | "ip6"), Some("dscp" | "tos")) => Stmt::Rewrite("rewrites DSCP"),
        (Some("ip"), Some("ttl")) | (Some("ip6"), Some("hoplimit")) => Stmt::Rewrite("rewrites the TTL"),
        (Some("ip" | "ip6"), Some("ecn")) => Stmt::Rewrite("rewrites ECN"),
        _ => Stmt::Rewrite("rewrites packet fields"),
    }
}
