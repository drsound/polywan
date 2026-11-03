//! The offload ruleset scanner (SPEC.md FR-OFL-7, FR-OFL-8, FR-CT-4;
//! design note 11 D8 and "11b session 7"): pure, over the listings the
//! inspection lane takes. Every source (the JSON listing of `nft`, the
//! lines of `iptables-nft-save` that tell the options of iptables-nft's
//! opaque `xt` expressions, `iptables-legacy-save`, `ebtables-legacy -L`)
//! is translated into one form, chains of rules made of conditions and
//! statements ([`json`], [`save`]), and analysed once:
//!
//! - the established pass follows every base chain on the prerouting,
//!   forward and postrouting hooks (and ingress chains on listed devices
//!   at the flowtable's priority) with the set of packet classes still
//!   possible, a class being a family, a protocol (TCP or UDP, all the
//!   flowtable accelerates) and an admitted pair of eligible configured
//!   interfaces; `type nat` chains are skipped, the kernel running them
//!   only for a connection's first packets;
//! - the zone pass looks for conntrack zones on traffic of configured
//!   interfaces in every chain, without the established pruning;
//! - the bridge pass looks for filtering of the bridge family on listed
//!   bridges.

pub mod json;
pub mod save;
mod xt;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::doc::Code;
use crate::nftscan::matches_name;

/// The flowtable's priority, and that of PolyWAN's admission and evidence
/// chains (`nft::OFFLOAD_PRIORITY`).
const LAST: i32 = crate::nft::OFFLOAD_PRIORITY;

/// The deepest chain nesting followed: nftables' own jump stack.
const DEPTH: usize = 16;

/// Where a chain comes from: what the findings name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Nft,
    IptablesLegacy,
    EbtablesLegacy,
}

/// A netfilter hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    Ingress,
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
    Other,
}

/// A base chain's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Filter,
    Nat,
    Route,
}

/// The families a table's packets have: `ip` IPv4 only, `ip6` IPv6 only,
/// the others both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Families {
    V4,
    V6,
    Both,
    /// The bridge family (the bridge pass).
    Bridge,
    /// `arp`: never forwarded IP traffic.
    None,
}

#[derive(Clone, Debug)]
pub struct Base {
    pub hook: Hook,
    pub priority: i32,
    pub kind: Kind,
    /// The ingress hook's devices; `None` when the listing does not show
    /// them (nftables 1.0.6 with `-t`).
    pub devices: Option<Vec<String>>,
    pub policy_drop: bool,
}

#[derive(Clone, Debug)]
pub struct Chain {
    /// `FAMILY TABLE CHAIN` (or `iptables-legacy TABLE CHAIN`).
    pub place: String,
    pub table: (String, String),
    pub name: String,
    pub families: Families,
    pub base: Option<Base>,
    pub rules: Vec<Rule>,
    pub source: Source,
}

#[derive(Clone, Debug, Default)]
pub struct Rule {
    pub conds: Vec<Cond>,
    pub stmts: Vec<Stmt>,
    /// What a finding shows: `handle N` or the saved line.
    pub text: String,
}

/// Interface names a condition matches, a trailing `*` being a prefix;
/// `unknown` for a named set PolyWAN could not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names {
    pub names: Vec<String>,
    pub negated: bool,
    pub unknown: bool,
}

impl Names {
    pub fn of(names: Vec<String>, negated: bool) -> Names {
        Names {
            names,
            negated,
            unknown: false,
        }
    }

    fn eval(&self, name: &str) -> Tri {
        if self.unknown {
            return Tri::Maybe;
        }
        let found = self.names.iter().any(|n| matches_name(n, name));
        Tri::from(found != self.negated)
    }

    /// A packet without that device (no output interface yet): the empty
    /// name, which only a negated or wildcard-everything list matches.
    fn eval_absent(&self) -> Tri {
        if self.unknown {
            return Tri::Maybe;
        }
        let found = self.names.iter().any(|n| n == "*" || n.is_empty());
        Tri::from(found != self.negated)
    }
}

/// The transport protocols a condition admits among those the flowtable
/// accelerates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protos {
    pub tcp: bool,
    pub udp: bool,
}

/// A rule's condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    Iif(Names),
    Oif(Names),
    /// The bridge a frame entered or leaves (`meta ibrname`/`obrname`,
    /// ebtables' `--logical-in`/`--logical-out`).
    BrIn(Names),
    BrOut(Names),
    /// The IP families admitted (`v4`, `v6`).
    Family {
        v4: bool,
        v6: bool,
    },
    Proto(Protos),
    /// `ct state`: whether the states matched include `established` and
    /// `invalid` (what a packet without a conntrack entry yet shows).
    State {
        established: bool,
        invalid: bool,
    },
    /// The rule matches only packets carrying the TCP SYN flag (O5).
    Syn,
    /// A packet-mark match: `value` under `mask`.
    Mark {
        value: u32,
        mask: u32,
        negated: bool,
    },
    /// Constant over a connection's packets (addresses, ports, `fib`,
    /// conntrack tuple, static sets).
    Selector,
    /// UDP destination port 68, DHCP's client port: a selector that also
    /// tells libvirt's CHECKSUM rule (DHCP replies the router sends).
    DhcpClient,
    /// Only IPv6 packets with a routing header of type 0 (RH0, deprecated
    /// by RFC 5095): per packet, except in a rule whose only per-packet
    /// condition it is and whose only effects drop or reject (owner,
    /// 2026-11-03: ufw's shipped rule; the RH0 packets of an accelerated
    /// connection pass, a documented residual).
    Rh0,
    /// Can differ between a connection's packets (FR-OFL-7's list).
    PerPacket(&'static str),
    /// Not classified.
    Unknown(String),
}

/// A verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `accept` ends the base chain, `drop` and `reject` the packet: both
    /// end the path here.
    Accept,
    Drop,
    Continue,
    Return,
    Jump(String),
    Goto(String),
}

/// What a vmap's key is, for an exact split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmapKey {
    Iif,
    Oif,
    State,
    Other,
}

/// A vmap's entries: the key's values (interface names, or states) with
/// the verdict; `None` for a named map PolyWAN could not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vmap {
    pub key: VmapKey,
    pub entries: Option<Vec<(Vec<String>, Verdict)>>,
}

/// A rule's statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// `notrack`, `ct helper set`, CHECKSUM, `flow add` (FR-CT-2's), NAT
    /// statements.
    Harmless,
    /// Counters, logging, comments, tracing: observation only (Codex
    /// PK11B-T73: what an RH0 drop may carry).
    Observe,
    /// A rate limit: a condition on some packets; `named` for a named one.
    Limit {
        named: bool,
    },
    /// Quotas and `ct count`: conditions on some packets.
    Quota,
    /// A packet-mark write: `copy` for the restore from the connection
    /// mark; `value` when literal.
    MarkWrite {
        copy: bool,
        value: Option<u32>,
    },
    /// A connection-mark write: `copy` for the save of the packet mark.
    CtMarkWrite {
        copy: bool,
        value: Option<u32>,
    },
    /// MSS clamping.
    Mss,
    /// iptables' CHECKSUM: fills in partial checksums (Codex PK11B-T35).
    Checksum,
    /// A rewrite of some packets' fields (DSCP, priority, TTL, payload),
    /// or a set update.
    Rewrite(&'static str),
    Queue,
    /// `ct zone set`: the literal zone, `None` when computed.
    Zone(Option<u32>),
    Verdict(Verdict),
    Vmap(Vmap),
    Unknown(String),
}

/// Three-valued truth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Maybe,
}

impl From<bool> for Tri {
    fn from(b: bool) -> Tri {
        if b { Tri::True } else { Tri::False }
    }
}

impl Tri {
    fn and(self, o: Tri) -> Tri {
        match (self, o) {
            (Tri::False, _) | (_, Tri::False) => Tri::False,
            (Tri::True, Tri::True) => Tri::True,
            _ => Tri::Maybe,
        }
    }
}

/// A set of packet classes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Bits(Vec<u64>);

impl Bits {
    fn empty(n: usize) -> Bits {
        Bits(vec![0; n.div_ceil(64)])
    }
    fn set(&mut self, i: usize) {
        self.0[i / 64] |= 1 << (i % 64);
    }
    fn has(&self, i: usize) -> bool {
        self.0[i / 64] & (1 << (i % 64)) != 0
    }
    fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }
    fn and(&self, o: &Bits) -> Bits {
        Bits(self.0.iter().zip(&o.0).map(|(a, b)| a & b).collect())
    }
    fn or(&self, o: &Bits) -> Bits {
        Bits(self.0.iter().zip(&o.0).map(|(a, b)| a | b).collect())
    }
    fn minus(&self, o: &Bits) -> Bits {
        Bits(self.0.iter().zip(&o.0).map(|(a, b)| a & !b).collect())
    }
    fn ones(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len() * 64).filter(|i| self.has(*i))
    }
}

/// A packet class.
#[derive(Clone, Debug)]
struct Class {
    v4: bool,
    tcp: bool,
    /// The input and output sides: a configured interface's name, a
    /// bridge port (bridge pass), or `None` when unknown (zone pass, the
    /// other side) or absent.
    iif: Side,
    oif: Side,
    /// The bridge (bridge pass).
    bridge: Option<String>,
    /// What `ct state` shows at the chain's place (Codex PK11B-T33).
    ct: Ct,
}

/// What an established connection's packet shows to `ct state`: before
/// conntrack's prerouting hook (priority -200) and at ingress, no entry is
/// attached and the state reads `invalid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ct {
    Established,
    Invalid,
    Unknown,
}

/// conntrack's own priority on prerouting and output.
const CONNTRACK: i32 = -200;

fn ct_view(hook: Hook, priority: i32) -> Ct {
    match hook {
        Hook::Ingress => Ct::Invalid,
        Hook::Prerouting | Hook::Output if priority < CONNTRACK => Ct::Invalid,
        Hook::Prerouting | Hook::Output if priority == CONNTRACK => Ct::Unknown,
        _ => Ct::Established,
    }
}

#[derive(Clone, Debug)]
enum Side {
    Name(String),
    /// No such device yet (the output interface at prerouting).
    Absent,
    /// Not known: every match on it is "maybe".
    Unknown,
    /// One of these devices (a frame of a bridge: one of its ports or the
    /// bridge itself).
    OneOf(Vec<String>),
}

impl Side {
    fn eval(&self, n: &Names) -> Tri {
        match self {
            Side::Name(s) => n.eval(s),
            Side::Absent => n.eval_absent(),
            Side::Unknown => Tri::Maybe,
            Side::OneOf(v) => {
                let all = v.iter().all(|d| n.eval(d) == Tri::True);
                let none = v.iter().all(|d| n.eval(d) == Tri::False);
                if all {
                    Tri::True
                } else if none {
                    Tri::False
                } else {
                    Tri::Maybe
                }
            }
        }
    }
}

/// What the scan analyses against: the running configuration's eligible
/// interfaces and the offload plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// The eligible configured interfaces, in slot order.
    pub ends: Vec<String>,
    /// The admitted pairs `(input slot, output slot)` (FR-OFL-4).
    pub pairs: Vec<(usize, usize)>,
    /// The flowtable's devices.
    pub devices: BTreeSet<String>,
    /// The listed bridges with their ports.
    pub bridges: BTreeMap<String, BTreeSet<String>>,
    /// Every configured interface (the zone pass, also with offload off).
    pub configured: Vec<String>,
    /// The declared overlays' transport fwmarks (the mark exemption).
    pub overlay_marks: Vec<u32>,
    /// PolyWAN's field of the packet mark.
    pub field: u32,
}

/// A finding of the scan.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    pub code: Code,
    /// The interface or bridge a per-interface code concerns.
    pub interface: Option<String>,
    /// `FAMILY TABLE CHAIN` of the rule.
    pub place: String,
    /// The rule (`handle N` or the saved line), or what of the chain.
    pub rule: String,
    /// What the rule does that the code is about.
    pub what: String,
}

/// The analysis.
struct Scan<'a> {
    chains: &'a [Chain],
    /// Chain index by (table, name).
    index: HashMap<(&'a (String, String), &'a str), usize>,
    scope: &'a Scope,
    /// Overlay marks no rule can write (the exemption).
    exempt: Vec<u32>,
    found: BTreeSet<Found>,
}

/// The pass being run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Established,
    Zone,
    Bridge,
}

/// A rule's evaluation over the live classes: where it surely matches and
/// where it may.
struct Matched {
    sure: Bits,
    any: Bits,
}

impl<'a> Scan<'a> {
    fn new(chains: &'a [Chain], scope: &'a Scope) -> Scan<'a> {
        let index = chains
            .iter()
            .enumerate()
            .map(|(i, c)| ((&c.table, c.name.as_str()), i))
            .collect();
        let exempt = exempt_marks(chains, scope);
        Scan {
            chains,
            index,
            scope,
            exempt,
            found: BTreeSet::new(),
        }
    }

    fn find(&mut self, code: Code, interface: Option<&str>, chain: &Chain, rule: &str, what: &str) {
        self.found.insert(Found {
            code: legacy_code(code, chain.source),
            interface: interface.map(str::to_owned),
            place: chain.place.clone(),
            rule: rule.to_owned(),
            what: what.to_owned(),
        });
    }

    fn eval_cond(&self, c: &Cond, k: &Class, pass: Pass, syn: bool) -> Tri {
        match c {
            Cond::Iif(n) => k.iif.eval(n),
            Cond::Oif(n) => k.oif.eval(n),
            Cond::BrIn(n) | Cond::BrOut(n) => match (&k.bridge, pass) {
                (Some(b), Pass::Bridge) => n.eval(b),
                _ => Tri::Maybe,
            },
            Cond::Family { v4, v6 } => match pass {
                // The zone pass's classes carry no family (PK11B-T43).
                Pass::Bridge | Pass::Zone => Tri::Maybe,
                _ => Tri::from(if k.v4 { *v4 } else { *v6 }),
            },
            Cond::Proto(p) => match pass {
                Pass::Established => Tri::from(if k.tcp { p.tcp } else { p.udp }),
                _ => Tri::Maybe,
            },
            Cond::State { established, invalid } => match (pass, k.ct) {
                (Pass::Established, Ct::Established) => Tri::from(*established),
                (Pass::Established, Ct::Invalid) => Tri::from(*invalid),
                _ => Tri::Maybe,
            },
            Cond::Syn => match pass {
                Pass::Established if !k.tcp => Tri::False,
                _ if syn => Tri::True,
                _ => Tri::Maybe,
            },
            Cond::Mark { value, mask, negated } => {
                if *mask == u32::MAX && self.exempt.contains(value) && pass == Pass::Established {
                    // Forwarded packets never carry a declared overlay's
                    // transport mark (Codex PK11-D2).
                    Tri::from(*negated)
                } else {
                    Tri::Maybe
                }
            }
            Cond::Selector | Cond::DhcpClient | Cond::Rh0 | Cond::PerPacket(_) | Cond::Unknown(_) => Tri::Maybe,
        }
    }

    fn matched(&self, rule: &Rule, live: &Bits, classes: &[Class], pass: Pass, syn: bool) -> Matched {
        let mut sure = Bits::empty(classes.len());
        let mut any = Bits::empty(classes.len());
        for i in live.ones() {
            let t = rule
                .conds
                .iter()
                .fold(Tri::True, |t, c| t.and(self.eval_cond(c, &classes[i], pass, syn)));
            match t {
                Tri::True => {
                    sure.set(i);
                    any.set(i);
                }
                Tri::Maybe => any.set(i),
                Tri::False => {}
            }
        }
        Matched { sure, any }
    }

    /// Whether the vmap entry's values match class `k`: exact for interface
    /// and state keys.
    fn entry(&self, key: &VmapKey, values: &[String], k: &Class, pass: Pass) -> Tri {
        let n = Names::of(values.to_vec(), false);
        match key {
            VmapKey::Iif => k.iif.eval(&n),
            VmapKey::Oif => k.oif.eval(&n),
            VmapKey::State if pass == Pass::Established => match k.ct {
                Ct::Established => Tri::from(values.iter().any(|v| v == "established")),
                Ct::Invalid => Tri::from(values.iter().any(|v| v == "invalid")),
                Ct::Unknown => Tri::Maybe,
            },
            _ => Tri::Maybe,
        }
    }

    /// Follows chain `ci` with the live classes; returns the classes that
    /// may come back and those of them reached per packet.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        ci: usize,
        live: Bits,
        tainted: Bits,
        syn: bool,
        classes: &[Class],
        pass: Pass,
        depth: usize,
        memo: &mut HashMap<(usize, Bits, Bits, bool), (Bits, Bits)>,
    ) -> (Bits, Bits) {
        let key = (ci, live.clone(), tainted.clone(), syn);
        if let Some(r) = memo.get(&key) {
            return r.clone();
        }
        let chains = self.chains;
        let chain = &chains[ci];
        let mut live = live;
        let mut tainted = tainted.and(&live);
        let mut back = Bits::empty(classes.len());
        let mut back_tainted = Bits::empty(classes.len());
        if depth > DEPTH {
            self.find(
                Code::OffloadInspectionIncomplete,
                None,
                chain,
                "",
                "chains nested deeper than PolyWAN follows",
            );
            return (live.clone(), live);
        }
        for rule in &chain.rules {
            if live.is_empty() {
                break;
            }
            let m = self.matched(rule, &live, classes, pass, syn);
            if m.any.is_empty() {
                continue;
            }
            let rule_syn = syn || rule.conds.contains(&Cond::Syn);
            // An RH0 drop never splits a connection's packets (owner,
            // 2026-11-03): it is no cause, and taints nothing.
            let rh0_exempt = pass == Pass::Established && rh0_drop(rule);
            let per_packet = rule
                .conds
                .iter()
                .any(|c| matches!(c, Cond::PerPacket(_)) || (*c == Cond::Rh0 && !rh0_exempt))
                || rule.stmts.iter().any(|s| matches!(s, Stmt::Limit { .. } | Stmt::Quota));
            // A path that only some packets take stays tainted (Codex
            // PK11B-T72): the exemption is the rule's own RH0 condition.
            let reached_tainted = !tainted.and(&m.any).is_empty();
            self.judge(
                chain,
                rule,
                pass,
                rule_syn,
                per_packet,
                reached_tainted,
                &m.any,
                classes,
            );
            // A SYN-only rule never splits a connection's established
            // packets (O5): it neither taints nor ends anything for them.
            let syn_exempt = rule_syn && !syn && pass == Pass::Established && only_verdicts(rule);
            let mut exact = if syn_exempt {
                Bits::empty(classes.len())
            } else {
                m.sure.clone()
            };
            // A per-packet condition splits a connection's packets only
            // when the rule has a verdict (a throttled log does not).
            let has_verdict = rule
                .stmts
                .iter()
                .any(|s| matches!(s, Stmt::Verdict(v) if *v != Verdict::Continue) || matches!(s, Stmt::Vmap(_)));
            let splits = per_packet && !syn_exempt && has_verdict;
            for s in &rule.stmts {
                match s {
                    Stmt::Limit { .. } | Stmt::Quota => exact = Bits::empty(classes.len()),
                    Stmt::Verdict(v) => {
                        self.verdict(
                            v,
                            &m.any,
                            &mut exact,
                            &mut live,
                            &mut tainted,
                            &mut back,
                            &mut back_tainted,
                            splits,
                            rule_syn,
                            classes,
                            pass,
                            depth,
                            memo,
                            chain,
                        );
                        break;
                    }
                    Stmt::Vmap(vm) => {
                        // The exact part as the statements before left it: a
                        // limit makes the map's verdicts partial (PK11B-T39).
                        self.vmap(
                            vm,
                            rule,
                            &m.any,
                            &exact,
                            &mut live,
                            &mut tainted,
                            &mut back,
                            &mut back_tainted,
                            splits,
                            rule_syn,
                            classes,
                            pass,
                            depth,
                            memo,
                            chain,
                        );
                        break;
                    }
                    _ => {}
                }
            }
            if splits {
                tainted = tainted.or(&m.any.and(&live));
            }
        }
        back_tainted = back_tainted.or(&tainted.and(&live));
        back = back.or(&live);
        // A base chain's policy applies to what reaches its end and to what
        // returns from it, explicitly or through a goto (PK11B-T40).
        if let Some(b) = &chain.base
            && b.policy_drop
            && !back_tainted.is_empty()
            && matches!(pass, Pass::Established)
        {
            self.find(
                Code::OffloadEstablishedRule,
                None,
                chain,
                "policy drop",
                "drops what earlier rules let through only for some packets",
            );
        }
        if let Some(b) = &chain.base
            && b.policy_drop
            && !back.is_empty()
            && pass == Pass::Bridge
        {
            self.bridge_finding(chain, &back, classes, "policy drop", "drops frames");
        }
        memo.insert(key, (back.clone(), back_tainted.clone()));
        (back, back_tainted)
    }

    #[allow(clippy::too_many_arguments)]
    fn verdict(
        &mut self,
        v: &Verdict,
        any: &Bits,
        exact: &mut Bits,
        live: &mut Bits,
        tainted: &mut Bits,
        back: &mut Bits,
        back_tainted: &mut Bits,
        splits: bool,
        syn: bool,
        classes: &[Class],
        pass: Pass,
        depth: usize,
        memo: &mut HashMap<(usize, Bits, Bits, bool), (Bits, Bits)>,
        chain: &Chain,
    ) {
        // The zone pass never ends a path: it looks at every reachable
        // rule.
        if pass == Pass::Zone {
            *exact = Bits::empty(classes.len());
        }
        match v {
            Verdict::Accept | Verdict::Drop => *live = live.minus(exact),
            Verdict::Continue => {}
            Verdict::Return => {
                *back = back.or(any);
                *back_tainted = back_tainted.or(&tainted.and(any));
                // Returned on some packets only (PK11B-T40).
                if splits {
                    *back_tainted = back_tainted.or(any);
                }
                *live = live.minus(exact);
            }
            Verdict::Jump(t) | Verdict::Goto(t) => {
                let Some(ti) = self.index.get(&(&chain.table, t.as_str())).copied() else {
                    self.find(
                        Code::OffloadInspectionIncomplete,
                        None,
                        chain,
                        "",
                        &format!("a jump to chain {t}, which the listing does not show"),
                    );
                    return;
                };
                let into = if splits { tainted.or(any) } else { tainted.and(any) };
                let (r, rt) = self.walk(ti, any.clone(), into, syn, classes, pass, depth + 1, memo);
                if matches!(v, Verdict::Goto(_)) {
                    *back = back.or(&r);
                    *back_tainted = back_tainted.or(&rt);
                    *live = live.minus(exact);
                } else {
                    *live = live.minus(exact).or(&exact.and(&r));
                    *tainted = tainted.or(&rt);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn vmap(
        &mut self,
        vm: &Vmap,
        rule: &Rule,
        reached: &Bits,
        exact_in: &Bits,
        live: &mut Bits,
        tainted: &mut Bits,
        back: &mut Bits,
        back_tainted: &mut Bits,
        splits: bool,
        syn: bool,
        classes: &[Class],
        pass: Pass,
        depth: usize,
        memo: &mut HashMap<(usize, Bits, Bits, bool), (Bits, Bits)>,
        chain: &Chain,
    ) {
        let Some(entries) = &vm.entries else {
            self.find(
                Code::OffloadInspectionIncomplete,
                None,
                chain,
                "",
                "a verdict map PolyWAN could not read",
            );
            return;
        };
        for (values, v) in entries {
            let mut sure = Bits::empty(classes.len());
            let mut any = Bits::empty(classes.len());
            for i in reached.ones() {
                match self.entry(&vm.key, values, &classes[i], pass) {
                    Tri::True => {
                        any.set(i);
                        if exact_in.has(i) {
                            sure.set(i);
                        }
                    }
                    Tri::Maybe => any.set(i),
                    Tri::False => {}
                }
            }
            if any.is_empty() {
                continue;
            }
            // A drop entry the reached classes select, on a split or tainted
            // path, drops some packets (PK11B-T39, T52).
            let exempt = syn && only_verdicts(rule);
            if *v == Verdict::Drop && !exempt && pass == Pass::Established && (splits || !tainted.and(&any).is_empty())
            {
                self.find(
                    Code::OffloadEstablishedRule,
                    None,
                    chain,
                    &rule.text,
                    "drops some packets of established connections",
                );
            }
            let mut exact = sure;
            self.verdict(
                v,
                &any,
                &mut exact,
                live,
                tainted,
                back,
                back_tainted,
                splits,
                syn,
                classes,
                pass,
                depth,
                memo,
                chain,
            );
        }
    }

    /// The findings of a reached rule (FR-OFL-7, O5).
    #[allow(clippy::too_many_arguments)]
    fn judge(
        &mut self,
        chain: &Chain,
        rule: &Rule,
        pass: Pass,
        syn: bool,
        per_packet: bool,
        tainted: bool,
        any: &Bits,
        classes: &[Class],
    ) {
        match pass {
            Pass::Zone => {
                for s in &rule.stmts {
                    if let Stmt::Zone(z) = s
                        && *z != Some(0)
                    {
                        let names: BTreeSet<String> = any
                            .ones()
                            .filter_map(|i| match (&classes[i].iif, &classes[i].oif) {
                                (Side::Name(n), _) | (_, Side::Name(n)) => Some(n.clone()),
                                _ => None,
                            })
                            .collect();
                        let what = match z {
                            Some(z) => format!("conntrack zone {z}"),
                            None => "a computed conntrack zone".to_owned(),
                        };
                        for n in names {
                            self.find(Code::ConntrackZoneUnsupported, Some(&n), chain, &rule.text, &what);
                        }
                    }
                }
                return;
            }
            Pass::Bridge => {
                let filters = rule.stmts.iter().find_map(|s| match s {
                    Stmt::Harmless
                    | Stmt::Observe
                    | Stmt::Limit { .. }
                    | Stmt::Quota
                    | Stmt::Verdict(Verdict::Accept | Verdict::Continue | Verdict::Return)
                    | Stmt::Verdict(Verdict::Jump(_) | Verdict::Goto(_)) => None,
                    Stmt::Verdict(Verdict::Drop) => Some("drops frames"),
                    Stmt::Vmap(_) => None,
                    _ => Some("changes frames"),
                });
                if let Some(what) = filters {
                    self.bridge_finding(chain, any, classes, &rule.text, what);
                }
                return;
            }
            Pass::Established => {}
        }
        let mut unknown: Option<String> = rule.conds.iter().find_map(|c| match c {
            Cond::Unknown(u) => Some(u.clone()),
            _ => None,
        });
        let mut established: Option<&str> = None;
        let exempt = syn && only_verdicts(rule) && pass == Pass::Established;
        for s in &rule.stmts {
            match s {
                Stmt::Queue => {
                    self.find(
                        Code::OffloadNfqueue,
                        None,
                        chain,
                        &rule.text,
                        "passes packets to a program (NFQUEUE)",
                    );
                }
                Stmt::MarkWrite { copy: false, .. } => {
                    self.find(
                        Code::OffloadMarkWrite,
                        None,
                        chain,
                        &rule.text,
                        "writes the packet mark",
                    );
                }
                // Only the restore is excepted (FR-OFL-7): the save writes.
                Stmt::CtMarkWrite { .. } => {
                    self.find(
                        Code::OffloadMarkWrite,
                        None,
                        chain,
                        &rule.text,
                        "writes the connection mark",
                    );
                }
                Stmt::Rewrite(what) => {
                    established.get_or_insert(what);
                }
                // Fills the checksums of packets whose checksum is left to the
                // device (`skb_checksum_help`): a rewrite, except on DHCP
                // replies to clients, which the router sends itself
                // (libvirt's rule).
                Stmt::Checksum => {
                    if !rule.conds.contains(&Cond::DhcpClient) {
                        established.get_or_insert("fills in checksums");
                    }
                }
                Stmt::Mss => {
                    if !exempt {
                        established.get_or_insert("clamps the TCP MSS of every packet");
                    }
                }
                Stmt::Unknown(u) => {
                    unknown.get_or_insert_with(|| u.clone());
                }
                Stmt::Verdict(Verdict::Drop) if (per_packet || tainted) && !exempt => {
                    established.get_or_insert(if per_packet {
                        "drops some packets of established connections"
                    } else {
                        "drops what earlier rules let through only for some packets"
                    });
                }
                Stmt::MarkWrite { .. }
                | Stmt::Zone(_)
                | Stmt::Harmless
                | Stmt::Observe
                | Stmt::Limit { .. }
                | Stmt::Quota
                | Stmt::Verdict(_)
                | Stmt::Vmap(_) => {}
            }
        }
        if let Some(what) = established {
            self.find(Code::OffloadEstablishedRule, None, chain, &rule.text, what);
        }
        if let Some(u) = unknown {
            self.find(
                Code::OffloadInspectionIncomplete,
                None,
                chain,
                &rule.text,
                &format!("uses {u}, which PolyWAN cannot classify"),
            );
        }
    }

    fn bridge_finding(&mut self, chain: &Chain, any: &Bits, classes: &[Class], rule: &str, what: &str) {
        let bridges: BTreeSet<String> = any.ones().filter_map(|i| classes[i].bridge.clone()).collect();
        for b in bridges {
            self.find(Code::OffloadBridgeFilter, Some(&b), chain, rule, what);
        }
    }

    /// The established pass's classes for a base chain. The protocols are
    /// TCP and UDP because PolyWAN admits only those into its flowtable
    /// (`nft::generate`'s `OFFLOAD_L4`; Linux also offloads GRE, Codex
    /// PK11B-T31): the universe grows with the admission.
    fn classes(&self, chain: &Chain, hook: Hook, priority: i32) -> Vec<Class> {
        let ct = ct_view(hook, priority);
        let mut v = Vec::new();
        let fams: &[bool] = match chain.families {
            Families::V4 => &[true],
            Families::V6 => &[false],
            Families::Both => &[true, false],
            Families::Bridge | Families::None => &[],
        };
        for (i, o) in &self.scope.pairs {
            let (Some(a), Some(b)) = (self.scope.ends.get(*i), self.scope.ends.get(*o)) else {
                continue;
            };
            for v4 in fams {
                for tcp in [true, false] {
                    let (iif, oif) = match hook {
                        Hook::Prerouting => (Side::Name(a.clone()), Side::Absent),
                        Hook::Ingress => (Side::Unknown, Side::Unknown),
                        _ => (Side::Name(a.clone()), Side::Name(b.clone())),
                    };
                    v.push(Class {
                        v4: *v4,
                        tcp,
                        iif,
                        oif,
                        bridge: None,
                        ct,
                    });
                }
            }
        }
        v
    }

    fn run(&mut self, ci: usize, classes: &[Class], pass: Pass) {
        if classes.is_empty() {
            return;
        }
        let mut all = Bits::empty(classes.len());
        for i in 0..classes.len() {
            all.set(i);
        }
        let mut memo = HashMap::new();
        self.walk(ci, all, Bits::empty(classes.len()), false, classes, pass, 0, &mut memo);
    }

    fn established(&mut self) {
        let chains = self.chains;
        for (ci, c) in chains.iter().enumerate() {
            let Some(b) = &c.base else { continue };
            if c.families == Families::Bridge || c.families == Families::None || b.kind != Kind::Filter {
                continue;
            }
            match b.hook {
                Hook::Prerouting | Hook::Forward | Hook::Postrouting => {
                    if b.priority == LAST && matches!(b.hook, Hook::Forward | Hook::Postrouting) {
                        self.find(
                            Code::OffloadChainPriority,
                            None,
                            c,
                            &format!("priority {LAST}"),
                            "runs at the priority of PolyWAN's offload chains, in an undefined order with them",
                        );
                    }
                    let classes = self.classes(c, b.hook, b.priority);
                    self.run(ci, &classes, Pass::Established);
                }
                // "At or after" the flowtable, which is at the maximum.
                Hook::Ingress if b.priority == LAST => {
                    let listed = b
                        .devices
                        .as_ref()
                        .is_none_or(|d| d.iter().any(|d| self.scope.devices.contains(d)));
                    // FR-OFL-7: the chain itself, whatever its rules (Codex
                    // PK11B-T36): at the flowtable's priority its order with
                    // the flowtable is undefined.
                    if listed {
                        self.find(
                            Code::OffloadEstablishedRule,
                            None,
                            c,
                            &format!("priority {}", b.priority),
                            "runs on the ingress hook of an accelerated device at or after the flowtable's priority",
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn zones(&mut self) {
        let chains = self.chains;
        for (ci, c) in chains.iter().enumerate() {
            let Some(b) = &c.base else { continue };
            if matches!(c.families, Families::Bridge | Families::None) {
                continue;
            }
            let mut classes = Vec::new();
            for n in &self.scope.configured {
                let (iif, oif) = match b.hook {
                    Hook::Output => (Side::Unknown, Side::Name(n.clone())),
                    Hook::Postrouting => (Side::Unknown, Side::Name(n.clone())),
                    _ => (Side::Name(n.clone()), Side::Unknown),
                };
                classes.push(Class {
                    v4: true,
                    tcp: true,
                    iif,
                    oif,
                    bridge: None,
                    ct: Ct::Unknown,
                });
                if matches!(b.hook, Hook::Forward) {
                    classes.push(Class {
                        v4: true,
                        tcp: true,
                        iif: Side::Unknown,
                        oif: Side::Name(n.clone()),
                        bridge: None,
                        ct: Ct::Unknown,
                    });
                }
            }
            // Zones are set before conntrack's lookup: any chain may do it.
            self.run(ci, &classes, Pass::Zone);
        }
    }

    fn bridges(&mut self) {
        let chains = self.chains;
        for (ci, c) in chains.iter().enumerate() {
            if c.families != Families::Bridge || c.base.is_none() {
                continue;
            }
            let mut classes = Vec::new();
            for (br, ports) in &self.scope.bridges {
                let mut devices: Vec<String> = ports.iter().cloned().collect();
                devices.push(br.clone());
                for p in ports {
                    for (iif, oif) in [
                        (Side::Name(p.clone()), Side::OneOf(devices.clone())),
                        (Side::OneOf(devices.clone()), Side::Name(p.clone())),
                    ] {
                        classes.push(Class {
                            v4: true,
                            tcp: true,
                            iif,
                            oif,
                            bridge: Some(br.clone()),
                            ct: Ct::Unknown,
                        });
                    }
                }
            }
            self.run(ci, &classes, Pass::Bridge);
        }
    }
}

/// O5: under SYN, a rule whose effects are only verdicts, MSS clamping and
/// an anonymous limit is no cause.
/// A rule that matches only RH0 packets and whose only effects drop or
/// reject them (counters, logs and comments aside), its other conditions
/// selectors.
fn rh0_drop(rule: &Rule) -> bool {
    rule.conds.contains(&Cond::Rh0)
        && rule
            .conds
            .iter()
            .all(|c| !matches!(c, Cond::PerPacket(_) | Cond::Unknown(_) | Cond::Syn))
        && rule.stmts.contains(&Stmt::Verdict(Verdict::Drop))
        && rule
            .stmts
            .iter()
            .all(|s| matches!(s, Stmt::Observe | Stmt::Verdict(Verdict::Drop)))
}

fn only_verdicts(rule: &Rule) -> bool {
    rule.stmts.iter().all(|s| {
        matches!(
            s,
            Stmt::Harmless
                | Stmt::Observe
                | Stmt::Mss
                | Stmt::Limit { named: false }
                | Stmt::Verdict(_)
                | Stmt::Vmap(_)
        ) || matches!(s, Stmt::MarkWrite { copy: true, .. })
    })
}

/// The established code of a legacy rule (owner O9).
fn legacy_code(code: Code, source: Source) -> Code {
    match (code, source) {
        (Code::OffloadEstablishedRule, Source::IptablesLegacy) => Code::OffloadIptablesLegacy,
        (c, _) => c,
    }
}

/// The declared overlays' marks no rule can give a forwarded packet: a
/// value enters the marks only through a literal or computed write (the
/// copies between the packet and connection marks carry what is there).
fn exempt_marks(chains: &[Chain], scope: &Scope) -> Vec<u32> {
    let mut writes: Vec<Option<u32>> = Vec::new();
    for s in chains.iter().flat_map(|c| &c.rules).flat_map(|r| &r.stmts) {
        match s {
            Stmt::MarkWrite { copy: false, value } | Stmt::CtMarkWrite { copy: false, value } => writes.push(*value),
            Stmt::Unknown(_) => writes.push(None),
            _ => {}
        }
    }
    scope
        .overlay_marks
        .iter()
        .copied()
        .filter(|m| m & !scope.field != 0)
        .filter(|m| !writes.iter().any(|w| w.is_none_or(|w| w == *m)))
        .collect()
}

/// The sources of one scan.
#[derive(Clone, Debug, Default)]
pub struct Inputs<'a> {
    /// `nft -j -t list ruleset`.
    pub ruleset: Option<&'a serde_json::Value>,
    /// The listings of the named sets and maps [`json::wanted`] asks for.
    pub sets: &'a [serde_json::Value],
    /// `ip{,6}tables-nft-save -t TABLE` for the tables [`json::wanted`]
    /// asks for: (family `ip` or `ip6`, table, output or error).
    pub nft_saved: &'a [(String, String, Result<String, String>)],
    /// The kernel's `xt` expressions of each table in `nft_saved` that
    /// could not be listed: (family, table, expressions or error).
    pub nft_kernel: &'a [(String, String, Result<crate::netlink::nftables::TableXt, String>)],
    /// `ip{,6}tables-legacy-save -t TABLE` for each legacy table:
    /// (family `ip` or `ip6`, table, output or error).
    pub legacy: &'a [(String, String, Result<String, String>)],
    /// `ebtables-legacy -t TABLE -L` for each loaded table module.
    pub ebtables: &'a [(String, Result<String, String>)],
}

/// Scans the ruleset (FR-OFL-7, FR-OFL-8, FR-CT-4).
pub fn scan(inputs: &Inputs, scope: &Scope) -> Vec<Found> {
    let mut chains = Vec::new();
    let mut found = BTreeSet::new();
    if let Some(r) = inputs.ruleset {
        let (c, f) = json::chains(r, inputs.sets, inputs.nft_saved, inputs.nft_kernel);
        chains.extend(c);
        found.extend(f);
    }
    for (family, table, saved) in inputs.legacy {
        match saved {
            Ok(text) => chains.extend(save::legacy_chains(family, table, text)),
            Err(e) => {
                found.insert(Found {
                    code: Code::OffloadInspectionIncomplete,
                    interface: None,
                    place: format!("{} {table}", save::legacy_program(family)),
                    rule: String::new(),
                    what: format!("the legacy table could not be read: {}", crate::doc::printable(e, 256)),
                });
            }
        }
    }
    for (table, listed) in inputs.ebtables {
        match listed {
            Ok(text) => chains.extend(save::ebtables_chains(table, text)),
            Err(e) => {
                found.insert(Found {
                    code: Code::OffloadInspectionIncomplete,
                    interface: None,
                    place: format!("ebtables-legacy {table}"),
                    rule: String::new(),
                    what: format!("the legacy table could not be read: {}", crate::doc::printable(e, 256)),
                });
            }
        }
    }
    let mut s = Scan::new(&chains, scope);
    s.established();
    s.zones();
    s.bridges();
    found.extend(std::mem::take(&mut s.found));
    // The zone pass's findings also suspend offload (FR-OFL-7, FR-CT-4).
    let zones: Vec<Found> = found
        .iter()
        .filter(|f| f.code == Code::ConntrackZoneUnsupported)
        .map(|f| Found {
            code: Code::OffloadConntrackZone,
            ..f.clone()
        })
        .collect();
    found.extend(zones);
    found.into_iter().collect()
}

#[cfg(test)]
mod tests;
