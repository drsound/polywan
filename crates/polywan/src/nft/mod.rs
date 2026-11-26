//! nftables ruleset generator (SPEC.md §4.7, §6, §7). The ruleset is
//! generated from the configuration and from the observed [`Snapshot`]:
//! the current names of the interfaces the configuration identifies and the
//! elements of the runtime sets (FR-FW-5). The managed mode installs and
//! `export-nft` prints the same generator's output (FR-FW-3).

mod generate;
mod repr;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use ipnet::IpNet;

use crate::config::Resolved;
use crate::model::{Family, UplinkId};

pub use generate::{
    CONFLICTED, EvidenceSet, KS_DISPATCH, KS_POST, REJECTING, Stage, conflict_counter, evidence_counter,
    evidence_set_name, evidence_sets, generate, kill_switch_counter, local_counter, parse_conflict_counter,
    parse_kill_switch_counter, parse_local_counter, parse_record_set, portal_set, record_set as record_set_name,
    transport_masks,
};
pub use repr::{
    AddrType, Base, Chain, ChainType, Counter, CtState, Direction, EVIDENCE_SIZE, EVIDENCE_TIMEOUT_S, Element, Field,
    Flowtable, Hook, Ifaces, L4, Label, Line, MarkOp, MarkTest, Match, Ports, RECORD_SIZE, RECORD_TIMEOUT_S, Reject,
    Rule, Set, SetKind, Side, Statement, Table, Verdict, comment, duration, evidence_size,
};

/// Name of the managed table (`inet`, FR-FW-1).
pub const TABLE: &str = "polywan";

/// Priority of the marking chains (§4.7).
pub const MARK_PRIORITY: i32 = -150;

/// Priority of the filter stages (§4.7 steps 3, 4 and 7).
pub const FILTER_PRIORITY: i32 = 0;

/// Priority of the offload admission and evidence chains and of the
/// flowtable: the last of their hooks (§4.7 steps 5 and 9, FR-OFL-4;
/// accepted by Linux 6.1 and 7.1 with nftables 1.0.6 and 1.1.7, S11a).
pub const OFFLOAD_PRIORITY: i32 = i32::MAX;

/// PolyWAN's flowtable (FR-OFL-2). The offload objects' names are fixed or
/// numbered by slot, so that the prepared removal (FR-OFL-9) and the
/// retirement name them without the configuration.
pub const FLOWTABLE: &str = "ofl_ft";

/// What the offload objects accelerate (FR-OFL-2, FR-OFL-3, design note 11
/// D2): built by the State from the observed system and the eligibility of
/// FR-OFL-3; `None` in the snapshot while offload is off, inactive or
/// suspended globally, and then no offload object exists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OffloadPlan {
    /// The flowtable's devices: every device of every eligible stack that
    /// exists (lower devices and bridge ports included).
    pub devices: BTreeSet<String>,
    /// The ifindex of each listed device when planned: another device
    /// taking a listed name makes the objects differ, so that they are
    /// re-created and hook it (FR-DISC-1, FR-OFL-2: Linux 6.1 and 6.12
    /// keep a flowtable on the device it hooked, which a rename takes
    /// away; 6.18, 7.0 and 7.1 follow the name; measured).
    pub incarnations: BTreeMap<String, u32>,
    /// The eligible configured interfaces by current name. An end's slot is
    /// its position in this order: the names of the per-slot chains and
    /// sets carry the slot, never the name.
    pub ends: BTreeMap<String, End>,
}

/// An eligible configured interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The interface of these uplinks: a connection between it and a
    /// downlink is admitted only with one of their path values.
    Uplink(BTreeSet<UplinkId>),
    /// A downlink: between two downlinks only with the field zero.
    Downlink,
}

/// The most devices one flowtable lists: Linux refuses a list of 256 or
/// more (`EFBIG`, `NFT_NETDEVICE_MAX`; measured on 6.1 and 7.1).
pub const FLOWTABLE_DEVICES_MAX: usize = 255;

/// Whether a device name can be listed in nftables text: the configured
/// names' alphabet (`config::check_interface_name`). The kernel accepts
/// more (quotes, `*`), which nftables would misread.
pub fn listable_device(name: &str) -> bool {
    crate::config::check_interface_name(name).is_ok()
}

impl OffloadPlan {
    /// Whether the kernel can take the plan's objects: the plan builder
    /// keeps every plan so; the generator installs no offload object
    /// otherwise, so that offload never fails the rest of the table (the
    /// kill switch's stages included).
    pub fn installable(&self) -> bool {
        self.devices.len() <= FLOWTABLE_DEVICES_MAX
            && self.devices.iter().chain(self.ends.keys()).all(|d| listable_device(d))
    }

    /// The pairs `(input slot, output slot)` whose connections are
    /// admitted (FR-OFL-4): uplink and downlink both ways, two downlinks.
    pub fn pairs(&self) -> Vec<(usize, usize)> {
        let ends: Vec<&End> = self.ends.values().collect();
        let mut v = Vec::new();
        for (i, a) in ends.iter().enumerate() {
            for (o, b) in ends.iter().enumerate() {
                let admitted = i != o && matches!((a, b), (End::Downlink, _) | (_, End::Downlink));
                if admitted {
                    v.push((i, o));
                }
            }
        }
        v
    }
}

/// A window whose set element gates an exception (FR-KS-4, FR-KS-10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowKind {
    /// The portal-login window of an uplink.
    Portal(UplinkId),
    /// The bootstrap window of an overlay.
    Bootstrap(UplinkId),
}

/// An open window: its length and its deadline on the daemon's
/// `CLOCK_BOOTTIME` (milliseconds, `state::boottime_ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub kind: WindowKind,
    pub timeout_ms: u64,
    pub deadline_ms: u64,
}

/// What the generator reads besides the configuration: the observed system
/// (design D5). Package 9 fills the transports, the local networks and the
/// bootstrap windows, 12 the names of interfaces identified by
/// `permanent_mac` and the portal window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    /// The current name of each configured uplink; an absent interface has
    /// no rule (FR-FW-5).
    pub uplinks: BTreeMap<UplinkId, String>,
    /// The current name of each downlink, by its index in the
    /// configuration.
    pub downlinks: BTreeMap<usize, String>,
    /// The interface of each configured overlay that exists.
    pub overlays: BTreeMap<UplinkId, String>,
    /// The devices of the declared uplinks' identity conflicts, which the
    /// kill switch guards (FR-KS-1, `Identification::conflicted`).
    pub conflicted: BTreeSet<String>,
    /// The derived transport selectors' values, by selector mask (FR-KS-5).
    pub transports: BTreeMap<u32, BTreeSet<u32>>,
    /// Each uplink's local networks by family (FR-KS-12).
    pub local_networks: BTreeMap<(UplinkId, Family), Vec<IpNet>>,
    pub windows: Vec<Window>,
    /// The offload objects' plan (FR-OFL-2), `None` without offload.
    pub offload: Option<OffloadPlan>,
}

impl Snapshot {
    /// The names without a view ([`Identification::configured`]): the
    /// interfaces identified by `interface`, none identified by
    /// `permanent_mac`. Offline commands and tests.
    ///
    /// [`Identification::configured`]: crate::identify::Identification::configured
    pub fn from_config(config: &Resolved) -> Snapshot {
        Snapshot::of(config, &crate::identify::Identification::configured(config))
    }

    /// The current names `identification` gives (FR-CFG-12, FR-FW-5), with
    /// empty runtime sets: what the system shows before any derivation.
    pub fn of(config: &Resolved, identification: &crate::identify::Identification) -> Snapshot {
        Snapshot {
            uplinks: crate::plan::Input::current_interfaces(config, identification),
            downlinks: identification.downlinks().map(|(k, n)| (k, n.to_owned())).collect(),
            overlays: config.overlays.iter().map(|o| (o.id, o.interface.clone())).collect(),
            conflicted: identification.conflicted(config).0.into_keys().collect(),
            ..Snapshot::default()
        }
    }
}

impl Table {
    /// The atomic replacement transaction (FR-FW-1): `add table` (so that
    /// the delete succeeds when the table is missing), `delete table`, the
    /// full table with the windows' remaining time at `now_ms`.
    pub fn transaction(&self, now_ms: u64) -> String {
        format!(
            "add table inet {TABLE}\ndelete table inet {TABLE}\n{}",
            self.render(now_ms)
        )
    }

    /// Whether `other` differs from this table at most in its runtime sets'
    /// elements (FR-FW-5): the change between them is then an elements
    /// transaction (design note 7 D3, CG-R7). A generated record or
    /// evidence set has no elements (the ruleset writes them).
    pub fn same_structure(&self, other: &Table) -> bool {
        self.flowtable == other.flowtable && self.same_besides_flowtable(other)
    }

    /// [`Table::same_structure`] as the kernel lists it: the flowtable's
    /// incarnations aside (the devices its names hooked when planned,
    /// FR-DISC-1), which a change of the objects alone follows. For the
    /// decisions that only what the kernel shows matters to (the kill
    /// switch's repair priority, a retirement of the installed objects;
    /// Fable PK12T-F1), never for an elements transaction (Codex PK12T-C5).
    pub fn same_listing(&self, other: &Table) -> bool {
        self.flowtable.as_ref().map(Flowtable::listed) == other.flowtable.as_ref().map(Flowtable::listed)
            && self.same_besides_flowtable(other)
    }

    fn same_besides_flowtable(&self, other: &Table) -> bool {
        self.mask == other.mask
            && self.counters == other.counters
            && self.chains == other.chains
            && self.sets.len() == other.sets.len()
            && self.sets.iter().zip(&other.sets).all(|(a, b)| {
                a.name == b.name
                    && a.kind == b.kind
                    && a.comment == b.comment
                    && (a.kind.runtime() || a.elements == b.elements)
            })
    }

    /// The runtime sets whose elements differ in `other`, a table of the
    /// same structure.
    pub fn drifted_sets(&self, other: &Table) -> Vec<String> {
        self.sets
            .iter()
            .zip(&other.sets)
            .filter(|(a, b)| a.kind.runtime() && a.elements != b.elements)
            .map(|(a, _)| a.name.clone())
            .collect()
    }

    /// The transport selectors, `(value, mask)`, that this table's
    /// transport sets hold (FR-KS-5): an escape relies on its selector's
    /// element (FR-REC-2).
    pub fn transport_elements(&self) -> BTreeSet<(u32, u32)> {
        self.sets
            .iter()
            .filter(|s| transport_set(&s.name))
            .filter_map(|s| {
                let mask = u32::from_str_radix(s.name.strip_prefix("transport_")?, 16).ok()?;
                Some(s.elements.iter().filter_map(move |e| match e {
                    Element::Mark(v) => Some((*v, mask)),
                    _ => None,
                }))
            })
            .flatten()
            .collect()
    }

    /// The windows open at `now_ms` in this table's window sets, by set
    /// name: each family with its deadline (FR-KS-4, FR-KS-10).
    pub fn open_windows(&self, now_ms: u64) -> BTreeMap<String, Vec<(Family, u64)>> {
        self.sets
            .iter()
            .filter(|s| window_set(&s.name))
            .filter_map(|s| {
                let open: Vec<(Family, u64)> = s
                    .elements
                    .iter()
                    .filter_map(|e| match e {
                        Element::Window {
                            family, deadline_ms, ..
                        } if *deadline_ms > now_ms => Some((*family, *deadline_ms)),
                        _ => None,
                    })
                    .collect();
                (!open.is_empty()).then(|| (s.name.clone(), open))
            })
            .collect()
    }

    /// The transaction replacing the elements of the runtime sets `sets`
    /// with this table's (FR-FW-5): `flush set` then `add element`, so that
    /// it never depends on the elements present, expired windows included.
    pub fn elements_transaction(&self, sets: &[String], now_ms: u64) -> Result<String, String> {
        let mut out = String::new();
        for name in sets {
            let set = self
                .set(name)
                .filter(|s| s.kind.runtime())
                .ok_or_else(|| format!("no runtime set {name} in table inet {TABLE}"))?;
            out.push_str(&format!("flush set inet {TABLE} {name}\n"));
            if let Some(e) = set.elements_text(now_ms) {
                out.push_str(&format!("add element inet {TABLE} {name} {e}\n"));
            }
        }
        Ok(out)
    }

    /// The transaction bringing the runtime sets `sets` from the elements
    /// applied before, given with each name, to this table's (FR-FW-5): only
    /// the elements that differ are deleted and added, so that a lookup of
    /// an unchanged one never fails while the kernel commits (Linux 6.1
    /// misses an interval set's element flushed and added again by the same
    /// transaction, fail-closed). A window set is flushed and filled again:
    /// its elements expire in the kernel on their own (FR-KS-7).
    pub fn elements_delta(&self, sets: &[(String, Vec<Element>)], now_ms: u64) -> Result<String, String> {
        let mut out = String::new();
        for (name, applied) in sets {
            let set = self
                .set(name)
                .filter(|s| s.kind.runtime())
                .ok_or_else(|| format!("no runtime set {name} in table inet {TABLE}"))?;
            if matches!(set.kind, SetKind::Window) {
                out.push_str(&self.elements_transaction(std::slice::from_ref(name), now_ms)?);
                continue;
            }
            let gone: Vec<Element> = applied.iter().filter(|e| !set.elements.contains(e)).cloned().collect();
            let new: Vec<Element> = set.elements.iter().filter(|e| !applied.contains(e)).cloned().collect();
            if let Some(e) = repr::elements_text(&gone, now_ms) {
                out.push_str(&format!("delete element inet {TABLE} {name} {e}\n"));
            }
            if let Some(e) = repr::elements_text(&new, now_ms) {
                out.push_str(&format!("add element inet {TABLE} {name} {e}\n"));
            }
        }
        Ok(out)
    }

    /// This table without its offload objects (the failure counters
    /// included).
    pub fn without_offload(&self) -> Table {
        Table {
            mask: self.mask,
            counters: self
                .counters
                .iter()
                .filter(|c| !offload_chain(&c.name))
                .cloned()
                .collect(),
            sets: self
                .sets
                .iter()
                .filter(|s| !matches!(s.kind, SetKind::Evidence(_)))
                .cloned()
                .collect(),
            flowtable: None,
            chains: self
                .chains
                .iter()
                .filter(|c| !offload_chain(&c.name))
                .cloned()
                .collect(),
        }
    }

    /// Whether `other` differs from this table at most in its offload
    /// objects (FR-OFL-7, design note 11 D7): the replacement between them
    /// suspends, resumes or changes offload alone, and needs no order with
    /// routing changes, so that it waits for none (Codex PK11-D3).
    pub fn same_except_offload(&self, other: &Table) -> bool {
        let (a, b) = (self.without_offload(), other.without_offload());
        a.same_structure(&b) && a.drifted_sets(&b).is_empty()
    }

    /// The runtime sets whose elements forwarded packets meet on their way:
    /// the sets a match of a rule reachable from a base chain on the
    /// forward or postrouting hook names (jumps and verdict maps followed),
    /// except the window sets, whose exceptions concern router-originated
    /// traffic, and the sets the ruleset writes (FR-OFL-5's own element
    /// changes, design note 11 Q5 and F13, security I2 of 11a-3a): a
    /// change of their elements retires.
    pub fn forwarded_sets(&self) -> BTreeSet<String> {
        let mut todo: Vec<&Chain> = self
            .chains
            .iter()
            .filter(|c| {
                c.base
                    .is_some_and(|b| matches!(b.hook, Hook::Forward | Hook::Postrouting))
            })
            .collect();
        let mut seen: BTreeSet<&str> = todo.iter().map(|c| c.name.as_str()).collect();
        let mut sets = BTreeSet::new();
        while let Some(chain) = todo.pop() {
            for line in &chain.lines {
                let Line::Rule(rule) = line else { continue };
                let matches = Rule {
                    matches: rule.matches.clone(),
                    ..Rule::default()
                }
                .render(self.mask);
                for word in matches.split(|c: char| c.is_whitespace() || c == ',' || c == '{' || c == '}') {
                    if let Some(name) = word.strip_prefix('@')
                        && self.set(name).is_some_and(|s| s.kind.runtime())
                        && !window_set(name)
                    {
                        sets.insert(name.to_owned());
                    }
                }
                let targets: Vec<&str> = match &rule.verdict {
                    Some(Verdict::Jump(t)) => vec![t.as_str()],
                    Some(Verdict::Vmap { to, .. }) => to.iter().map(|(_, t)| t.as_str()).collect(),
                    _ => Vec::new(),
                };
                for t in targets {
                    if seen.insert(t)
                        && let Some(c) = self.chain(t)
                    {
                        todo.push(c);
                    }
                }
            }
        }
        sets
    }

    /// The offload objects (FR-OFL-2): the flowtable, the evidence sets
    /// and the offload chains, without the failure counters, which stay
    /// across retirements (design note 11 F14). `None` without offload.
    fn offload_objects(&self) -> Option<Table> {
        Some(Table {
            mask: self.mask,
            counters: Vec::new(),
            sets: self
                .sets
                .iter()
                .filter(|s| matches!(s.kind, SetKind::Evidence(_)))
                .cloned()
                .collect(),
            flowtable: Some(self.flowtable.clone()?),
            chains: self.chains.iter().filter(|c| offload_chain(&c.name)).cloned().collect(),
        })
    }

    /// The offload objects with their failure counters: what the second
    /// phase of a replacement adds to the table applied without them
    /// ([`Phase::Installation`]).
    fn only_offload(&self) -> Table {
        Table {
            mask: self.mask,
            counters: self
                .counters
                .iter()
                .filter(|c| offload_chain(&c.name))
                .cloned()
                .collect(),
            sets: self
                .sets
                .iter()
                .filter(|s| matches!(s.kind, SetKind::Evidence(_)))
                .cloned()
                .collect(),
            flowtable: self.flowtable.clone(),
            chains: self.chains.iter().filter(|c| offload_chain(&c.name)).cloned().collect(),
        }
    }

    /// FR-OFL-5's retirement in one transaction (design note 11 D4): it
    /// flushes and deletes every offload chain, deletes every evidence set
    /// and the flowtable, then creates them again, so that the evidence is
    /// emptied by replacing the sets, never by a flush (a flush walks a set
    /// while the dataplane inserts). The rest of the table, the failure
    /// counters included, is untouched; its structure stays the one listed
    /// (S11a: 400 transactions under load on Linux 6.1 and 7.1). Valid only
    /// on an installed table whose offload objects have this structure.
    /// Applied alone only under the test hook
    /// [`crate::test_hooks::single_phase`]: PolyWAN retires in two phases
    /// ([`Phase`]).
    pub fn retirement(&self) -> Result<String, String> {
        self.recreation(true)
    }

    /// The retirement's transaction, with the flowtable's deletion or
    /// without it (the second phase, once the removal deleted it).
    fn recreation(&self, delete_flowtable: bool) -> Result<String, String> {
        let objects = self
            .offload_objects()
            .ok_or_else(|| format!("no offload objects in table inet {TABLE}"))?;
        let mut out = String::new();
        for c in &objects.chains {
            let _ = writeln!(out, "flush chain inet {TABLE} {}", c.name);
        }
        for c in &objects.chains {
            let _ = writeln!(out, "delete chain inet {TABLE} {}", c.name);
        }
        for s in &objects.sets {
            let _ = writeln!(out, "delete set inet {TABLE} {}", s.name);
        }
        if delete_flowtable {
            let _ = writeln!(out, "delete flowtable inet {TABLE} {FLOWTABLE}");
        }
        // No window set is among the objects: the time does not matter.
        out.push_str(&objects.render(0));
        Ok(out)
    }

    /// The inventory of the offload objects the kernel holds once this
    /// table's are installed over `previous`, the inventory before (Codex
    /// PK11B-T82): this table's offload objects, and every offload counter
    /// of both, since only a whole replacement deletes them.
    pub fn offload_inventory(&self, previous: Option<&Table>) -> Table {
        let mut t = self.only_offload();
        for c in previous.map(|p| p.counters.as_slice()).unwrap_or_default() {
            if offload_chain(&c.name) && !t.counters.iter().any(|x| x.name == c.name) {
                t.counters.push(c.clone());
            }
        }
        t
    }

    /// This table with the runtime sets' elements of `other`, a table of the
    /// same structure apart from the offload objects: the core's element
    /// change applied first, the offload objects kept as they are installed
    /// (Codex PK11B-T81).
    pub fn with_elements_of(&self, other: &Table) -> Table {
        let mut t = self.clone();
        for s in t.sets.iter_mut().filter(|s| s.kind.runtime()) {
            if let Some(o) = other.set(&s.name) {
                s.elements.clone_from(&o.elements);
            }
        }
        t
    }

    /// The installation of this table's offload objects over those the
    /// kernel may hold, whose inventory `from` is
    /// ([`Table::offload_inventory`]), with no flowtable left (Codex
    /// PK11B-T82, T83): every offload chain of either added bare (which
    /// keeps an existing base chain as it is, and creates a missing one),
    /// all flushed, then all deleted; every evidence set of either declared
    /// (with the inventory's definition when it has one: the kernel takes
    /// an existing set's declaration as it is) and deleted; then this
    /// table's objects, with its offload counters that the inventory lacks
    /// or holds with another definition (a slot's counter names its
    /// interface: those are deleted first). The counters the inventory
    /// holds as they are stay, and with them their counts; the rest of the
    /// table is untouched, the kill switch's records and counters included.
    pub fn reinstallation(&self, from: &Table) -> Result<String, String> {
        let mut objects = self
            .offload_objects()
            .ok_or_else(|| format!("no offload objects in table inet {TABLE}"))?;
        let mut chains: Vec<&str> = Vec::new();
        for c in from.chains.iter().chain(&objects.chains) {
            if offload_chain(&c.name) && !chains.contains(&c.name.as_str()) {
                chains.push(&c.name);
            }
        }
        let mut sets: Vec<Set> = from
            .sets
            .iter()
            .filter(|s| matches!(s.kind, SetKind::Evidence(_)))
            .cloned()
            .collect();
        for s in &objects.sets {
            if !sets.iter().any(|x| x.name == s.name) {
                sets.push(s.clone());
            }
        }
        let mut out = String::new();
        for verb in ["add", "flush", "delete"] {
            for c in &chains {
                let _ = writeln!(out, "{verb} chain inet {TABLE} {c}");
            }
        }
        if !sets.is_empty() {
            let declared = Table {
                mask: self.mask,
                counters: Vec::new(),
                sets: sets
                    .iter()
                    .map(|s| Set {
                        elements: Vec::new(),
                        ..s.clone()
                    })
                    .collect(),
                flowtable: None,
                chains: Vec::new(),
            };
            out.push_str(&declared.render(0));
            for s in &sets {
                let _ = writeln!(out, "delete set inet {TABLE} {}", s.name);
            }
        }
        objects.counters = self
            .counters
            .iter()
            .filter(|c| offload_chain(&c.name) && !from.counters.contains(c))
            .cloned()
            .collect();
        for c in &objects.counters {
            if from.counters.iter().any(|x| x.name == c.name) {
                let _ = writeln!(out, "delete counter inet {TABLE} {}", c.name);
            }
        }
        // No window set is among the objects: the time does not matter.
        out.push_str(&objects.render(0));
        Ok(out)
    }
}

/// One `nft` run of a change that carries the offload objects while old
/// ones may remain, applied in two phases (FR-OFL-5 as amended, design
/// note 11b session 4). Linux tears a flowtable's connections down in its
/// deferred destruction, which clears the offload flag of a connection
/// already admitted into a new flowtable when both exist (F3b): the
/// connection then stays accelerated without the flag, which conntrack no
/// longer extends. The release of a netfilter netlink socket waits for that
/// destruction (upstream 2c9f0293280e), so the old flowtable is destroyed
/// before the removal's `nft` exits, and only then is the new one created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The old objects removed: for a retirement, the removal by fixed
    /// names ([`offload_removal`]); for a replacement, the whole table
    /// without the objects, so that the kill switch's and routing's rules
    /// never wait for offload.
    Removal,
    /// On a kernel whose flush waits only for queued work
    /// ([`crate::offload::kernel::Release::conditional_flush`]): a
    /// transaction whose own deferred work is queued behind the removal's,
    /// so that the release of its socket waits until the removal's has
    /// ended (Codex PK11B-T11, T12; measured on Debian's 6.1.90).
    Barrier,
    /// The objects created: the retirement's transaction without the
    /// flowtable's deletion, or the objects added to the table.
    Installation,
}

impl Phase {
    pub fn word(self) -> &'static str {
        match self {
            Phase::Removal => "removal",
            Phase::Barrier => "barrier",
            Phase::Installation => "installation",
        }
    }
}

/// The barrier's chain: created, then deleted, in one transaction. The
/// deletion's transaction is released by the deferred work (unlike a
/// creation's), and `create` fails on an unexpected existing chain instead
/// of deleting it (Codex PK11B-T12).
pub const BARRIER_CHAIN: &str = "ofl_barrier";

/// The barrier's transaction ([`Phase::Barrier`]).
pub fn barrier() -> String {
    format!("create chain inet {TABLE} {BARRIER_CHAIN}\ndelete chain inet {TABLE} {BARRIER_CHAIN}\n")
}

/// A change the nftables lane applies, rendered right before `nft` runs so
/// that a queued or retried change never carries an outdated remaining time
/// (FR-KS-7).
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    /// The whole table (FR-FW-1).
    Replace(Arc<Table>),
    /// The elements of runtime sets, from this table (FR-FW-5): each set's
    /// name with the elements applied before.
    Elements(Arc<Table>, Vec<(String, Vec<Element>)>),
    /// The offload objects of this table, re-created (FR-OFL-5,
    /// [`Table::retirement`]).
    Retire(Arc<Table>),
    /// The removal of the offload objects by their fixed names
    /// ([`offload_removal`], FR-OFL-9), whatever the rest of the table.
    RemoveOffload,
    /// A difference of the offload objects alone (FR-OFL-7; Codex
    /// PK11B-T81..T85): `to`'s objects replace those the kernel may hold,
    /// whose inventory `from` is ([`Table::offload_inventory`]), as a
    /// retirement re-creates them: the rest of the table stays, so that the
    /// kill switch's records and every counter survive, where a whole
    /// replacement empties and resets them. `held`: whether the kernel may
    /// hold a flowtable, which the first of two phases then removes by
    /// name; otherwise that phase is the barrier's transaction, which the
    /// kernels whose flush is conditional need before a new flowtable
    /// (Codex PK11B-T16), and which fails nothing.
    Offload {
        from: Arc<Table>,
        to: Arc<Table>,
        held: bool,
    },
}

impl Change {
    /// The change from `applied`, the table last applied, to `desired`
    /// (design note 7 D3, CG-R7): the elements of the runtime sets that
    /// differ, as their own transaction, when nothing else does; the whole
    /// table otherwise, and always for a `repair` (the table missing or
    /// altered, or its notifications lost).
    pub fn between(applied: Option<&Table>, desired: &Arc<Table>, repair: bool) -> Change {
        match applied {
            Some(t) if !repair && t.same_structure(desired) => {
                let sets = t.drifted_sets(desired);
                if sets.is_empty() {
                    Change::Replace(Arc::clone(desired))
                } else {
                    let sets = sets
                        .into_iter()
                        .map(|name| {
                            let applied = t.set(&name).map(|s| s.elements.clone()).unwrap_or_default();
                            (name, applied)
                        })
                        .collect();
                    Change::Elements(Arc::clone(desired), sets)
                }
            }
            _ => Change::Replace(Arc::clone(desired)),
        }
    }

    /// The retirement of `desired`'s offload objects on `applied`, the
    /// table last applied (FR-OFL-5, design note 11 D4): only the offload
    /// objects when nothing else differs, the whole table otherwise (a
    /// replacement re-creates the objects and is itself a retirement,
    /// FR-OFL-2), and always for a `repair`, as in [`Change::between`].
    /// `None` when `desired` has no offload objects.
    pub fn retirement(applied: Option<&Table>, desired: &Arc<Table>, repair: bool) -> Option<Change> {
        desired.flowtable.as_ref()?;
        let installed = !repair
            && applied.is_some_and(|t| {
                std::ptr::eq(t, &**desired)
                    || (t.same_listing(desired)
                        && t.sets
                            .iter()
                            .zip(&desired.sets)
                            .all(|(a, b)| !a.kind.runtime() || a.elements == b.elements))
            });
        Some(if installed {
            Change::Retire(Arc::clone(desired))
        } else {
            Change::Replace(Arc::clone(desired))
        })
    }

    pub fn render(&self, now_ms: u64) -> Result<String, String> {
        match self {
            Change::Replace(t) => Ok(t.transaction(now_ms)),
            Change::Elements(t, sets) => t.elements_delta(sets, now_ms),
            Change::Retire(t) => t.retirement(),
            Change::RemoveOffload => Ok(offload_removal()),
            // In one transaction only with no flowtable in the kernel
            // (`Phase`: two otherwise).
            Change::Offload { from, to, .. } => to.reinstallation(from),
        }
    }

    /// Whether the change creates offload objects ([`Phase`]: applied in
    /// two phases while old ones may remain).
    pub fn carries_offload(&self) -> bool {
        match self {
            Change::Retire(_) => true,
            Change::Replace(t) | Change::Offload { to: t, .. } => t.flowtable.is_some(),
            Change::Elements(..) | Change::RemoveOffload => false,
        }
    }

    /// One phase of a change that carries the offload objects
    /// ([`Change::carries_offload`]).
    pub fn render_phase(&self, phase: Phase, now_ms: u64) -> Result<String, String> {
        match (self, phase) {
            (_, Phase::Barrier) => Ok(barrier()),
            (Change::Retire(_) | Change::Offload { held: true, .. }, Phase::Removal) => Ok(offload_removal()),
            (Change::Offload { held: false, .. }, Phase::Removal) => Ok(barrier()),
            (Change::Offload { from, to, .. }, Phase::Installation) => to.reinstallation(from),
            (Change::Retire(t), Phase::Installation) => t.recreation(false),
            (Change::Replace(t), Phase::Removal) if t.flowtable.is_some() => {
                Ok(t.without_offload().transaction(now_ms))
            }
            // No window set is among the objects: the time does not matter.
            // The table's declaration would create a table another program
            // deleted meanwhile, holding only the objects: the barrier's
            // chain first fails the transaction then (Codex PK11B-T19).
            (Change::Replace(t), Phase::Installation) if t.flowtable.is_some() => {
                Ok(format!("{}{}", barrier(), t.only_offload().render(0)))
            }
            _ => Err("this nftables change carries no offload objects".to_owned()),
        }
    }
}

/// The offload chains that the removal flushes (FR-OFL-9, design note 11
/// D10): the admission and evidence base chains and the one chain that
/// adds to the flowtable. Every other offload chain is reached only from
/// these.
pub const OFFLOAD_REMOVAL_CHAINS: [&str; 3] = ["ofl_admit", "ofl_add", "ofl_evidence"];

/// The transaction that removes the offload objects by their fixed names
/// (FR-OFL-9, design note 11 D10, S11a): valid whatever the configuration
/// and the interfaces, so that it is prepared at startup for
/// `remove-offload` and applied at once when a retirement cannot be
/// (security review 11a 3b1, M2). After it nothing is admitted or recorded
/// and the flowtable is gone; the per-slot chains and the evidence sets
/// stay, unreferenced and inert, until the next replacement. A chain it
/// flushes is added first (`add chain` changes nothing when the chain
/// exists), so that leftovers missing one are still removed (Codex
/// PK11A-R44); without the flowtable the whole transaction fails with
/// `ENOENT`, changing nothing.
pub fn offload_removal() -> String {
    let mut out = String::new();
    for c in OFFLOAD_REMOVAL_CHAINS {
        let _ = writeln!(out, "add chain inet {TABLE} {c}");
    }
    for c in OFFLOAD_REMOVAL_CHAINS {
        let _ = writeln!(out, "flush chain inet {TABLE} {c}");
    }
    let _ = writeln!(out, "delete flowtable inet {TABLE} {FLOWTABLE}");
    out
}

/// Whether a set of PolyWAN's table holds runtime elements (FR-FW-5), by
/// its name: the elements are compared with the desired ones (FR-REC-6).
pub fn runtime_set(name: &str) -> bool {
    transport_set(name) || name.starts_with("local_") || window_set(name)
}

/// Whether a set of PolyWAN's table is one of the kill switch's records of
/// rejected packets (FR-KS-9, [`SetKind::Record`]): the ruleset writes its
/// elements, which are never compared, flushed or recorded.
pub fn record_set(name: &str) -> bool {
    parse_record_set(name).is_some()
}

/// Whether a set of PolyWAN's table is an evidence set of FR-OFL-4
/// ([`SetKind::Evidence`]): the ruleset writes its elements, which are never
/// compared (FR-REC-6), flushed or recorded.
pub fn evidence_set(name: &str) -> bool {
    name.starts_with("ofl_o_") || name.starts_with("ofl_r_")
}

/// Whether a chain of PolyWAN's table is one of the offload chains, which a
/// retirement re-creates (FR-OFL-5).
pub fn offload_chain(name: &str) -> bool {
    name.starts_with("ofl_")
}

/// Whether a set of PolyWAN's table holds an overlay's transport selectors
/// (FR-KS-5).
pub fn transport_set(name: &str) -> bool {
    name.starts_with("transport_")
}

/// Whether a set of PolyWAN's table gates a window: a portal-login or the
/// bootstrap window (FR-KS-4, FR-KS-10).
pub fn window_set(name: &str) -> bool {
    name.starts_with("portal_") || name == "bootstrap"
}

/// Transaction removing the table (FR-REC-4); succeeds when it is missing.
pub fn removal() -> String {
    format!("add table inet {TABLE}\ndelete table inet {TABLE}\n")
}

#[cfg(test)]
mod tests;
