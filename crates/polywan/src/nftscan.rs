//! Inspections of other software's nftables rules, best effort, from the
//! JSON listings of `nft` (SPEC.md FR-CT-1, FR-CT-6, FR-NAT-4,
//! FR-ROUTE-10, FR-FW-7): the rules of iptables-nft are included, those of
//! iptables-legacy are never seen (FR-FW-6). PolyWAN's own table is never
//! inspected here. Opaque `xt` statements of iptables-nft are not
//! interpreted, except the source NAT targets.

use serde_json::Value;

use crate::model::Family;
use crate::nft::TABLE;

/// A rule of another table: where it is and its expressions.
struct Foreign<'a> {
    /// `FAMILY TABLE CHAIN`.
    place: String,
    expr: &'a [Value],
}

fn objects(listing: &Value) -> impl Iterator<Item = &Value> {
    listing.get("nftables").and_then(Value::as_array).into_iter().flatten()
}

fn place(o: &Value, chain: &str) -> String {
    format!(
        "{} {} {}",
        o.get("family").and_then(Value::as_str).unwrap_or("?"),
        o.get("table").and_then(Value::as_str).unwrap_or("?"),
        o.get(chain).and_then(Value::as_str).unwrap_or("?")
    )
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
            .filter(|b| (63..=127).contains(b))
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
fn matches_name(listed: &str, name: &str) -> bool {
    match listed.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => listed == name,
    }
}

/// Source NAT in chains of other tables that applies to the interfaces
/// `uplinks` (FR-NAT-4, best effort): a `masquerade` or `snat` statement
/// (iptables-nft's targets included) in a rule that names an uplink in an
/// output interface match, or that excludes interfaces only or matches none
/// (firewalld's `oifname != "lo"`). Left out: rules for marked traffic
/// (Tailscale's), rules restricted to a source and a destination
/// (Docker's hairpin), and rules that exclude interfaces for one source
/// network (Docker's and libvirt's bridges).
pub fn source_nat(ruleset: &Value, uplinks: &[&str]) -> Vec<(String, NatOn)> {
    let mut v: Vec<(String, NatOn)> = Vec::new();
    for r in foreign(ruleset) {
        let nat = r.expr.iter().any(|s| {
            s.get("masquerade").is_some()
                || s.get("snat").is_some()
                || s.get("xt")
                    .is_some_and(|x| x["type"] == "target" && matches!(x["name"].as_str(), Some("MASQUERADE" | "SNAT")))
        });
        if !nat {
            continue;
        }
        let matched = |key: &str, field: &str| {
            r.expr.iter().filter_map(|s| s.get("match")).any(|m| {
                let l = &m["left"];
                l["meta"]["key"] == key
                    || l["ct"]["key"] == key
                    || l["&"][0]["meta"]["key"] == key
                    || l["&"][0]["ct"]["key"] == key
                    || (matches!(l["payload"]["protocol"].as_str(), Some("ip" | "ip6"))
                        && l["payload"]["field"] == field)
            })
        };
        let (saddr, daddr) = (matched("", "saddr"), matched("", "daddr"));
        if matched("mark", "") || (saddr && daddr) {
            continue;
        }
        let oif: Vec<&Value> = r
            .expr
            .iter()
            .filter_map(|s| s.get("match"))
            .filter(|m| matches!(m["left"]["meta"]["key"].as_str(), Some("oifname" | "oif")))
            .collect();
        let on = if oif.is_empty() {
            NatOn::Every
        } else {
            let positive: Vec<&&Value> = oif
                .iter()
                .filter(|m| matches!(m["op"].as_str(), Some("==" | "in")))
                .collect();
            if positive.is_empty() {
                // Interfaces excluded: for one source network, a bridge's
                // own translation; otherwise every other interface.
                if saddr
                    || uplinks
                        .iter()
                        .any(|u| oif.iter().flat_map(|m| names(&m["right"])).any(|n| matches_name(&n, u)))
                {
                    continue;
                }
                NatOn::Every
            } else {
                let named: Vec<String> = positive.iter().flat_map(|m| names(&m["right"])).collect();
                let hit: Vec<String> = uplinks
                    .iter()
                    .filter(|u| named.iter().any(|n| matches_name(n, u)))
                    .map(|u| (*u).to_owned())
                    .collect();
                if hit.is_empty() {
                    continue;
                }
                NatOn::Uplinks(hit)
            }
        };
        // One entry per chain: every interface wins over named uplinks.
        match (v.iter_mut().find(|(p, _)| *p == r.place), on) {
            (None, on) => v.push((r.place, on)),
            (Some((_, old)), NatOn::Every) => *old = NatOn::Every,
            (Some((_, NatOn::Uplinks(old))), NatOn::Uplinks(new)) => {
                for n in new {
                    if !old.contains(&n) {
                        old.push(n);
                    }
                }
            }
            (Some((_, NatOn::Every)), NatOn::Uplinks(_)) => {}
        }
    }
    v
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
        let r = rules(&[
            ("ip nat", &format!("[{},{masq}]", addr("saddr", lan))),
            // Docker's bridge and hairpin rules, Tailscale's marked traffic.
            (
                "ip docker",
                &format!(
                    "[{},{},{masq}]",
                    addr("saddr", r#"{"prefix":{"addr":"172.17.0.0","len":16}}"#),
                    oif("!=", r#""docker0""#)
                ),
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
            ("inet polywan", r#"[{"masquerade":null}]"#),
        ]);
        assert_eq!(
            source_nat(&r, &["wana", "wanb"]),
            [
                ("ip nat c".to_owned(), NatOn::Every),
                ("inet firewalld c".to_owned(), NatOn::Every),
                ("ip named c".to_owned(), NatOn::Uplinks(vec!["wana".into()])),
                (
                    "ip many c".to_owned(),
                    NatOn::Uplinks(vec!["wana".into(), "wanb".into()])
                ),
            ]
        );
        // An administrator's table named polywan in another family is
        // inspected (PK6-R8).
        assert_eq!(
            source_nat(&rules(&[("ip polywan", r#"[{"masquerade":null}]"#)]), &["wana"]).len(),
            1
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
