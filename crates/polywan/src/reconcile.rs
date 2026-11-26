//! Reconciler (SPEC.md §12.2): diffs the desired artifacts against the
//! observed ones and orders the operations so that every intermediate state
//! keeps the invariants (FR-REC-1 to FR-REC-5, FR-REC-9; design note 7 D3):
//!
//! 1. route withdrawals, then route replacements (path tables; balancing and
//!    policy tables without uplinks whose mark assignments are not
//!    installed yet);
//! 2. the deletions that precede the nftables step: a lost overlay's
//!    lookups and pinned rule, then unused escapes; trailing local policies
//!    removed without the transition guard; a handed-back family's default
//!    stage;
//! 3. rule additions, guards first, then lookup rules in decreasing
//!    precedence, each source rule followed by its source guard, the final
//!    guard last; an overlay's rules only once its transport's set element
//!    is installed;
//! 4. the nftables table or its runtime elements, when they must change;
//! 5. local policy rules, which follow the table carrying their filter;
//! 6. routes that include the uplinks just given mark assignments;
//! 7. rule deletions in increasing precedence, each source guard before its
//!    source rule, class guards last, the transition guard after them;
//! 8. deletion of routes no rule looks up any more.
//!
//! The diff is stateless: every order follows from the observed view, the
//! desired state, the applied table and the installation [`Phase`], so that
//! a restart in the middle of any transition resumes it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use netlink_packet_route::RouteNetlinkMessage;

use crate::model::{Family, UplinkId};
use crate::netlink::msg::{self, ObservedRule};
use crate::netlink::{Client, EEXIST, ENOENT, ESRCH, KernelError, Mutation};
use crate::plan::{Action, Derivation, Desired, Layout, Route, RouteKey, Rule, RuleKind, Selector};
use crate::system::System;

/// One kernel or nftables operation.
#[derive(Clone, Debug)]
pub enum Op {
    ReplaceRoute(Route),
    AddRule(Rule),
    ApplyNft,
    DeleteRule(ObservedRule),
    /// A route of a table, tagged with `protocol` (IMPL-7: cleanup
    /// removes the routes of each layout with its own protocol).
    DeleteRoute {
        key: RouteKey,
        protocol: u8,
    },
}

impl Op {
    /// A route operation: routes of different tables are independent, so a
    /// route's failure or backoff holds back only the operations after its
    /// stage, not the next routes (PK7-D13).
    pub fn is_route(&self) -> bool {
        matches!(self, Op::ReplaceRoute(_) | Op::DeleteRoute { .. })
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Op::ReplaceRoute(r) => write!(f, "replace {} route of table {}", r.family, r.table),
            Op::AddRule(r) => write!(f, "add {} rule {} ({:?})", r.family, r.priority, r.kind),
            Op::ApplyNft => write!(f, "apply the nftables table"),
            Op::DeleteRule(r) => write!(f, "delete {} rule {}", r.family, r.priority),
            Op::DeleteRoute {
                key: (family, table, None),
                ..
            } => write!(f, "delete {family} route of table {table}"),
            Op::DeleteRoute {
                key: (family, table, Some(d)),
                ..
            } => write!(f, "delete {family} route {d} of table {table}"),
        }
    }
}

/// Installation order (FR-REC-1 steps 4 to 6): guards and landings; lookup
/// rules in decreasing precedence, in step 5's order (the transport escapes
/// before the lookups they protect, each source rule followed by its
/// guard, each local policy's second rule before its lookup rule); the
/// final guard last. The transition guard is installed before the rules it
/// protects (FR-REC-3).
fn install_rank(kind: RuleKind) -> (u8, u8) {
    use RuleKind as K;
    match kind {
        K::ProbeGuard
        | K::PathGuard
        | K::TerminalGuard
        | K::BypassLanding
        | K::EscapeLanding
        | K::DefaultLanding
        | K::DefaultLocalLanding
        | K::DefaultEscapeLanding => (0, 0),
        K::TransitionGuard => (0, 1),
        K::ProbeLookup(_) => (1, 0),
        K::MainBypass => (2, 0),
        K::BypassEscape => (3, 0),
        K::BypassLocal | K::BypassForeign => (3, 1),
        K::OverlayBypass(_) => (3, 2),
        K::PinnedLookup(_) => (4, 0),
        K::PathEscape => (4, 1),
        K::SourceLookup(_) | K::SourceGuard => (5, 0),
        K::SourceEscape => (5, 1),
        K::SelectionLookup(_) => (6, 0),
        K::StopRule => (7, 0),
        K::InterfaceLookup => (8, 0),
        K::LocalEscape => (9, 0),
        K::LocalPolicyEnd(k) => (10, 2 * k),
        K::LocalPolicyLookup(k) => (10, 2 * k + 1),
        K::PortalLookup => (11, 0),
        K::DefaultEscape => (12, 0),
        K::DefaultLocal | K::DefaultForeign => (12, 1),
        K::OverlayDefault(_) => (12, 2),
        K::VpnDefault => (13, 0),
        K::Balance => (14, 0),
        K::FinalGuard => (15, 0),
        // The unmanaged-family tail after the final guard (FR-REC-1 step
        // 6), its guard last; removed first, its guard first (FR-REC-4).
        K::TailAnchor => (15, 1),
        K::TailTransport => (15, 2),
        K::TailBypass => (15, 3),
        K::TailGuard => (15, 4),
    }
}

/// Removal order (FR-REC-4): the reverse of installation, each `goto`
/// before its landing (landings go with the class guards, last), each
/// source guard before its source rule, each local policy's lookup rule
/// before its second rule; rules of unknown role (not produced by this
/// version) go with the pinned rules.
fn removal_rank(kind: Option<RuleKind>) -> (u8, u8) {
    match kind {
        Some(RuleKind::TransitionGuard) => (16, 0),
        Some(k) => {
            let (rank, sub) = install_rank(k);
            (15 - rank, u8::MAX - sub)
        }
        None => removal_rank(Some(RuleKind::PinnedLookup(UplinkId::new(1).expect("1 is an id")))),
    }
}

/// Whether a rule is PolyWAN's: tagged with its protocol, at a priority it
/// owns (its range, the unmanaged-family tail's).
pub fn is_own_rule(r: &ObservedRule, layout: Layout, protocol: u8) -> bool {
    r.protocol == protocol && layout.owns(r.priority)
}

/// Whether a route is PolyWAN's: tagged with its protocol, in its tables.
pub fn is_own_route(r: &msg::ObservedRoute, layout: Layout, protocol: u8) -> bool {
    r.protocol == protocol && layout.tables().contains(&r.table)
}

/// Rules grouped by place (family and priority, part of every rule's
/// identity, FR-REC-6): a membership test looks at one place instead of
/// scanning every rule.
struct Places<'a, T>(BTreeMap<(Family, u32), Vec<&'a T>>);

impl<'a, T> Places<'a, T> {
    fn of(rules: impl IntoIterator<Item = &'a T>, place: impl Fn(&T) -> (Family, u32)) -> Self {
        let mut m: BTreeMap<(Family, u32), Vec<&'a T>> = BTreeMap::new();
        for r in rules {
            m.entry(place(r)).or_default().push(r);
        }
        Places(m)
    }

    fn any(&self, family: Family, priority: u32, f: impl Fn(&T) -> bool) -> bool {
        self.0.get(&(family, priority)).is_some_and(|v| v.iter().any(|r| f(r)))
    }
}

/// The observed rules by place.
fn observed_places<'a>(observed: &[&'a ObservedRule]) -> Places<'a, ObservedRule> {
    Places::of(observed.iter().copied(), |o| (o.family, o.priority))
}

/// The planned rules by place.
fn rule_places<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> Places<'a, Rule> {
    Places::of(rules, |r| (r.family, r.priority))
}

/// PolyWAN's rules as observed: tagged with its protocol, at its priorities.
pub fn observed_rules(system: &System, layout: Layout, protocol: u8) -> Vec<&ObservedRule> {
    system
        .rules
        .iter()
        .filter(|r| is_own_rule(r, layout, protocol))
        .collect()
}

pub fn route_present(system: &System, protocol: u8, r: &Route) -> bool {
    system
        .routes_in(r.family, r.table)
        .any(|o| o.protocol == protocol && o.as_planned().as_ref() == Some(r))
}

fn delete(key: RouteKey, protocol: u8) -> Op {
    Op::DeleteRoute { key, protocol }
}

/// The phase of the installation (FR-REC-1, FR-REC-8, design note 7 D12),
/// which selects the orders the diff follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Cold installation (nothing of PolyWAN was present): FR-REC-1's
    /// literal order, local policy pairs and escapes before the table, until
    /// the first table application (or, in external mode, the first pass
    /// with nothing left to do).
    Installing,
    /// A partial state found at startup: the missing guards and landings
    /// and the final guard first (FR-REC-8), then the runtime and
    /// add/remove orders, until a pass has nothing to do.
    Repairing,
    /// Active operation: the runtime and add/remove orders (FR-REC-2,
    /// FR-REC-3, FR-REC-9).
    Active,
}

/// Inputs of a diff besides the desired state.
pub struct DiffInput<'a> {
    pub layout: Layout,
    pub protocol: u8,
    pub families: &'a [Family],
    /// Desired state restricted to uplinks whose mark assignments are
    /// already installed (step 1); equal to `desired` when none is new.
    pub before_nft: &'a Desired,
    pub desired: &'a Desired,
    pub nft_pending: bool,
    pub phase: Phase,
    /// Managed firewall mode: PolyWAN's table orders the local policies'
    /// and the overlays' rules (FR-FW-2: none in external mode).
    pub managed: bool,
    /// The transport selectors whose set elements the applied table holds
    /// (FR-REC-2: an escape follows its element).
    pub elements: &'a BTreeSet<(u32, u32)>,
    /// The global settings are not applied (FR-DISC-7): only the
    /// withdrawals run, no addition or replacement that adds anything.
    pub withdrawals_only: bool,
}

/// The withdrawal part of installing `r` (FR-DISC-7, FR-HEALTH-5): the
/// installed balancing or selection route without the members `r` no
/// longer has, or its deletion when none is left; `None` when nothing is
/// withdrawn. Members `r` adds wait (PK7-R11).
fn withdrawal(system: &System, layout: Layout, protocol: u8, r: &Route) -> Option<Op> {
    if !(r.table == layout.balancing_table() || layout.is_selection_table(r.table)) {
        return None;
    }
    let o = system
        .routes_in(r.family, r.table)
        .filter(|o| o.protocol == protocol)
        .filter_map(|o| o.as_planned())
        .find(|o| o.key() == r.key())?;
    let same = |a: &crate::plan::NextHop, b: &crate::plan::NextHop| {
        (a.ifindex, a.gateway, a.onlink) == (b.ifindex, b.gateway, b.onlink)
    };
    let mut kept: Vec<crate::plan::NextHop> = o
        .nexthops
        .iter()
        .filter(|h| r.nexthops.iter().any(|d| same(d, h)))
        .cloned()
        .collect();
    if kept.len() == o.nexthops.len() {
        return None;
    }
    if kept.is_empty() {
        return Some(delete(o.key(), protocol));
    }
    if let [only] = kept.as_mut_slice() {
        only.weight = 1;
    }
    Some(Op::ReplaceRoute(Route { nexthops: kept, ..o }))
}

/// Whether a rule kind is one of the transport escapes (B + 101, B + 264,
/// B + 364, B + 467, B + 580).
fn is_escape(kind: RuleKind) -> bool {
    matches!(
        kind,
        RuleKind::BypassEscape
            | RuleKind::PathEscape
            | RuleKind::SourceEscape
            | RuleKind::LocalEscape
            | RuleKind::DefaultEscape
    )
}

/// Whether a rule follows its transport selector's element (FR-REC-2): an
/// escape, or the unmanaged-family tail's transport rule (32501), which
/// FR-ROUTE-3 makes an escape for these orders.
fn follows_element(kind: RuleKind) -> bool {
    is_escape(kind) || kind == RuleKind::TailTransport
}

/// The local policy slot `k` of a rule kind (B + 500 + 2k, B + 501 + 2k).
fn local_slot(kind: Option<RuleKind>) -> Option<u8> {
    match kind? {
        RuleKind::LocalPolicyLookup(k) | RuleKind::LocalPolicyEnd(k) => Some(k),
        _ => None,
    }
}

/// The transport selector an overlay rule depends on: an escape's mark, an
/// overlay lookup's inverted mark, an overlay's pinned rule's through the
/// table its overlay's lookups use (`tables`). `None` for the other rules.
fn transport_of(
    layout: Layout,
    kind: RuleKind,
    selector: &Selector,
    action: Action,
    tables: &BTreeMap<u32, (u32, u32)>,
) -> Option<(u32, u32)> {
    match kind {
        k if follows_element(k) => element_transport(layout, k, selector),
        RuleKind::OverlayBypass(_) | RuleKind::OverlayDefault(_) => selector.fwmark,
        RuleKind::PinnedLookup(_) => match action {
            Action::Lookup(t) if !layout.is_path_table(t) => tables.get(&t).copied(),
            _ => None,
        },
        _ => None,
    }
}

/// The transport selector a rule following its element stands for (an
/// escape's or the tail's transport rule's mark, B + 264's without its path
/// class); `None` for the other rules.
fn element_transport(layout: Layout, kind: RuleKind, selector: &Selector) -> Option<(u32, u32)> {
    if !follows_element(kind) {
        return None;
    }
    selector.fwmark.map(|m| layout.escaped_transport(kind, m))
}

/// Whether an observed rule belongs to a derived overlay: its bypass or
/// default lookup, or its pinned rule (which looks up a table that is not
/// PolyWAN's).
fn is_overlay_rule(layout: Layout, o: &ObservedRule) -> bool {
    match layout.kind(o.priority) {
        Some(RuleKind::OverlayBypass(_) | RuleKind::OverlayDefault(_)) => true,
        Some(RuleKind::PinnedLookup(_)) => {
            matches!(o.shape, Some((_, Action::Lookup(t))) if !layout.is_path_table(t))
        }
        _ => false,
    }
}

/// FR-REC-3, design note 7 D4: the families whose local policy rules change
/// in a way that needs the transition guard (B + 468). `desired` is the
/// desired state without the guard. The guard is wanted while the observed
/// local policy rules differ from the desired ones and either the guard is
/// already observed (it stays through the intermediate states of a rewrite
/// and across a restart) or the change is neither a pure append of whole
/// policies after the last complete observed slot nor a pure removal of the
/// trailing ones. `intent`: the families guarded by the previous pass, so
/// that a guard a third party deleted in the middle of a rewrite is
/// restored rather than the rest read as an append (PK7-D16). With
/// nothing to remove, rules missing that the last applied generation
/// already had (`applied`: its rules) are a repair of a third party's
/// deletion (FR-COEX-3), not a rewrite: no guard (PK7-F11, PK7-R7); without
/// that generation (a start) a change is guarded. A cold installation
/// installs none.
pub fn guarded_families(
    system: &System,
    layout: Layout,
    protocol: u8,
    desired: &Desired,
    phase: Phase,
    intent: &BTreeSet<Family>,
    applied: Option<&BTreeSet<Rule>>,
) -> BTreeSet<Family> {
    let observed = observed_rules(system, layout, protocol);
    let mut out = BTreeSet::new();
    if phase == Phase::Installing {
        return out;
    }
    for family in Family::ALL {
        let o: Vec<&&ObservedRule> = observed
            .iter()
            .filter(|o| o.family == family && local_slot(layout.kind(o.priority)).is_some())
            .collect();
        let d: Vec<&Rule> = desired
            .rules
            .iter()
            .filter(|r| r.family == family && local_slot(Some(r.kind)).is_some())
            .collect();
        let (o_at, d_at) = (
            Places::of(o.iter().map(|o| **o), |o| (o.family, o.priority)),
            rule_places(d.iter().copied()),
        );
        let missing: Vec<&&Rule> = d
            .iter()
            .filter(|r| !o_at.any(r.family, r.priority, |o| o.is(r, protocol)))
            .collect();
        let new: Vec<u8> = missing.iter().filter_map(|r| local_slot(Some(r.kind))).collect();
        let gone: Vec<u8> = o
            .iter()
            .filter(|o| !d_at.any(o.family, o.priority, |r| o.is(r, protocol)))
            .filter_map(|o| local_slot(layout.kind(o.priority)))
            .collect();
        if new.is_empty() && gone.is_empty() {
            continue;
        }
        let guard = layout.transition_guard(family);
        let guarded = intent.contains(&family) || observed.iter().any(|o| o.is(&guard, protocol));
        let last = |slots: &mut dyn Iterator<Item = u8>| slots.max();
        // The last observed slot, leaving out a slot that the last applied
        // generation did not have and whose rules are not all in place: an
        // append interrupted after the new policy's second rule (a failed
        // or retried step) is still an append; a slot that existed before
        // is a change of its policy (PK7-R16), and without that generation
        // (a start) nothing is left out.
        let slot_applied = |s: u8| {
            applied.is_none_or(|a| {
                a.iter()
                    .any(|r| r.family == family && local_slot(Some(r.kind)) == Some(s))
            })
        };
        let kept_o = last(
            &mut o
                .iter()
                .filter_map(|o| local_slot(layout.kind(o.priority)))
                .filter(|s| !new.contains(s) || slot_applied(*s)),
        );
        let kept_d = last(&mut d.iter().filter_map(|r| local_slot(Some(r.kind))));
        let after = |slots: &[u8], bound: Option<u8>| slots.iter().all(|s| bound.is_none_or(|b| *s > b));
        let append = gone.is_empty() && after(&new, kept_o);
        let trailing = new.is_empty() && after(&gone, kept_d);
        let repair = gone.is_empty() && applied.is_some_and(|a| missing.iter().all(|r| a.contains(r)));
        if guarded || !(append || trailing || repair) {
            out.insert(family);
        }
    }
    out
}

/// Computes the ordered operations (design note 7 D3): route withdrawals
/// and replacements; the deletions that precede the nftables step
/// (FR-REC-2's lost overlays, FR-REC-3's trailing local policies, FR-REC-9's
/// step 2); rule additions; the nftables step; the additions that follow it
/// (local policy rules); routes of newly assigned paths; rule deletions;
/// late route deletions.
pub fn diff(system: &System, d: &DiffInput) -> Vec<Op> {
    let mut ops = Vec::new();
    // Routes to withdraw. A route of a table that a desired rule still
    // looks up goes first, before the nftables step that a pass may wait
    // for: a runtime withdrawal (a path no longer ready, INV-2, IMPL-4; an
    // emptied selection or active set), compared for the other tables with
    // the state before the nftables replacement, so that a removed uplink
    // leaves the active set and the selection tables before its
    // assignments do (FR-REC-3, FR-REC-9), also when an added uplink takes
    // its place; the final state's routes come back after the replacement.
    // A route of a table that no desired rule looks up any more (a removed
    // uplink's path, a removed selection) goes last, after the rules and
    // the nftables rules that use it (FR-REC-3, FR-REC-4), except in a
    // family handed back, whose balancing and selection tables are emptied
    // first (FR-REC-9 step 1).
    let first = |&(family, table, _): &RouteKey| {
        let handed_back = !d.families.contains(&family)
            && (table == d.layout.balancing_table() || d.layout.is_selection_table(table));
        handed_back
            || d.desired
                .rules
                .iter()
                .any(|r| r.family == family && r.action == Action::Lookup(table))
    };
    let (early, late): (Vec<_>, Vec<_>) = observed_routes(system, d.layout, d.protocol)
        .into_iter()
        .filter(|key| {
            let wanted = if d.layout.is_path_table(key.1) {
                d.desired
            } else {
                d.before_nft
            };
            !wanted.routes.contains_key(key)
        })
        .partition(first);
    let mut replacements = Vec::new();
    for r in d.before_nft.routes.values() {
        if !route_present(system, d.protocol, r) {
            replacements.push(Op::ReplaceRoute(r.clone()));
        }
    }
    // The unmanaged-family tail's static rules that are missing go first,
    // outside a cold installation: they only block, a missing guard leaks
    // (FR-KS-8), and nothing they precede depends on them; so neither a
    // route in its backoff, which holds back what follows it, nor a pass
    // that makes only withdrawals delays them (Codex D38-R3, R9).
    let observed = observed_rules(system, d.layout, d.protocol);
    let observed_at = observed_places(&observed);
    let installed = |r: &Rule| observed_at.any(r.family, r.priority, |o| o.is(r, d.protocol));
    let tail_first = |r: &Rule| {
        d.phase != Phase::Installing
            && matches!(
                r.kind,
                RuleKind::TailAnchor | RuleKind::TailBypass | RuleKind::TailGuard
            )
    };
    let mut tail: Vec<&Rule> = d
        .desired
        .rules
        .iter()
        .filter(|r| tail_first(r) && !installed(r))
        .collect();
    tail.sort_by_key(|r| (install_rank(r.kind), r.family));
    ops.extend(tail.into_iter().cloned().map(Op::AddRule));
    if d.withdrawals_only {
        // FR-DISC-7: until the global settings are applied, the paths
        // leave the active set and the selections, nothing else (the tail
        // above excepted).
        ops.extend(early.iter().map(|&key| delete(key, d.protocol)));
        ops.extend(
            d.before_nft
                .routes
                .values()
                .filter_map(|r| withdrawal(system, d.layout, d.protocol, r)),
        );
        return ops;
    }
    // The table each derived overlay's lookups use, and their transport.
    let tables: BTreeMap<u32, (u32, u32)> = d
        .desired
        .rules
        .iter()
        .filter(|r| matches!(r.kind, RuleKind::OverlayBypass(_)))
        .filter_map(|r| match r.action {
            Action::LookupSuppress { table, .. } | Action::Lookup(table) => Some((table, r.selector.fwmark?)),
            _ => None,
        })
        .collect();
    // FR-REC-2: an overlay's escapes, pinned rule and lookups follow its
    // selector's element, except in a cold installation, where the table
    // arrives with the elements, and in external mode, where PolyWAN
    // installs no element.
    let gate_open =
        |t: Option<(u32, u32)>| t.is_none_or(|t| !d.managed || d.phase == Phase::Installing || d.elements.contains(&t));
    let mut adds: Vec<&Rule> = d
        .desired
        .rules
        .iter()
        .filter(|r| !tail_first(r) && !installed(r))
        .filter(|r| gate_open(transport_of(d.layout, r.kind, &r.selector, r.action, &tables)))
        .collect();
    // At a runtime derivation the bypass, local and default escapes precede
    // the overlay's pinned rule and lookups (FR-REC-2); the path and source
    // escapes keep their places after the pinned and source rules and their
    // guards in every phase, and a cold installation keeps FR-REC-1 step 5's.
    let rank = |k: RuleKind| match k {
        RuleKind::BypassEscape | RuleKind::LocalEscape | RuleKind::DefaultEscape if d.phase != Phase::Installing => {
            (3, 0)
        }
        k => install_rank(k),
    };
    adds.sort_by_key(|r| {
        let source_order = u8::from(r.kind == RuleKind::SourceGuard);
        (rank(r.kind), r.selector.source, source_order, r.family, r.priority)
    });
    // FR-REC-3: during active operation in managed mode, local policy rules
    // follow the nftables replacement that carries their filter and label
    // rules.
    let deferred = |r: &Rule| d.managed && d.phase != Phase::Installing && local_slot(Some(r.kind)).is_some();
    let (post, adds): (Vec<&Rule>, Vec<&Rule>) = adds.into_iter().partition(|r| deferred(r));
    let guarded: BTreeSet<Family> = d
        .desired
        .rules
        .iter()
        .filter(|r| r.kind == RuleKind::TransitionGuard)
        .map(|r| r.family)
        .collect();
    let desired_at = rule_places(&d.desired.rules);
    let mut deletes: Vec<&ObservedRule> = observed
        .iter()
        .copied()
        .filter(|o| !desired_at.any(o.family, o.priority, |r| o.is(r, d.protocol)))
        .collect();
    deletes.sort_by_key(|o| removal_key(d.layout, o));
    // Deletions before the nftables step: a lost overlay's lookups and
    // pinned rule, then the escapes no derived overlay uses (FR-REC-2);
    // the trailing local policies removed without the guard (FR-REC-3); a
    // handed-back family's overlay lookups, portal, VPN default and
    // balancing rules (FR-REC-9 step 2).
    let pre_table = |o: &ObservedRule| {
        let kind = d.layout.kind(o.priority);
        let handed_back = !d.families.contains(&o.family);
        // A lost transport's tail rule goes before its element (FR-REC-2).
        if kind == Some(RuleKind::TailTransport) {
            return true;
        }
        if handed_back {
            return matches!(
                kind,
                Some(
                    RuleKind::OverlayBypass(_)
                        | RuleKind::OverlayDefault(_)
                        | RuleKind::PortalLookup
                        | RuleKind::VpnDefault
                        | RuleKind::Balance
                )
            );
        }
        is_overlay_rule(d.layout, o)
            || kind.is_some_and(follows_element)
            || (d.managed && local_slot(kind).is_some() && !guarded.contains(&o.family))
    };
    let (early_rules, deletes): (Vec<&ObservedRule>, Vec<&ObservedRule>) =
        deletes.into_iter().partition(|o| pre_table(o));
    // Lookups and pinned rules first, escapes after them.
    let (lookups, escapes): (Vec<&ObservedRule>, Vec<&ObservedRule>) = early_rules
        .into_iter()
        .partition(|o| !d.layout.kind(o.priority).is_some_and(follows_element));
    let withdrawals = early.iter().map(|&key| delete(key, d.protocol));
    let early_rules = lookups.into_iter().chain(escapes).cloned().map(Op::DeleteRule);
    let adds = adds.into_iter().cloned().map(Op::AddRule);
    if d.phase == Phase::Repairing {
        // FR-REC-8: in a partial state what is missing comes first, in its
        // order: routes, guards and landings, lookup rules by decreasing
        // precedence, the final guard (the table follows); then the
        // configuration's change keeps the runtime and add/remove orders,
        // its prerequisite deletions included (PK7-D18, PK7-D23).
        ops.extend(replacements);
        ops.extend(adds);
        ops.extend(withdrawals);
        ops.extend(early_rules);
    } else {
        ops.extend(withdrawals);
        ops.extend(replacements);
        ops.extend(early_rules);
        ops.extend(adds);
    }
    if d.nft_pending {
        ops.push(Op::ApplyNft);
    }
    ops.extend(post.into_iter().cloned().map(Op::AddRule));
    for (key, r) in &d.desired.routes {
        if d.before_nft.routes.get(key) != Some(r) && (early.contains(key) || !route_present(system, d.protocol, r)) {
            ops.push(Op::ReplaceRoute(r.clone()));
        }
    }
    ops.extend(deletes.into_iter().cloned().map(Op::DeleteRule));
    for key in late {
        ops.push(delete(key, d.protocol));
    }
    ops
}

/// The kinds of the kill switch's routing artifacts (FR-KS-8, design note 7
/// D11): the way out of the transports, which is the only way out under the
/// kill switch: the escapes, the foreign-mark pairs, and every landing their
/// `goto` rules target; the final guard (B + 699), without which a lookup
/// that no PolyWAN table answers continues to the main table and can follow
/// a default route of an interface that is not an uplink, which no stage
/// covers (FR-KS-1, Mythos L6); and the unmanaged-family tail (FR-KS-6),
/// whose guard leaks the same way in the other family and whose anchor and
/// main-table rule keep foreign rules out of it and the family's specific
/// routes working. The others of layout H fail closed when missing (path
/// guards, lookups, pinned rules), so their removal leaks nothing.
pub fn kill_switch_kinds(layout: Layout) -> BTreeSet<RuleKind> {
    let roots = |k: RuleKind| {
        is_escape(k)
            || matches!(
                k,
                RuleKind::BypassLocal | RuleKind::BypassForeign | RuleKind::DefaultLocal | RuleKind::DefaultForeign
            )
    };
    let mut rules = layout.static_rules(Family::V4);
    rules.extend(layout.escape_rules(Family::V4, (1, 1)));
    let mut kinds = BTreeSet::new();
    for r in rules.iter().filter(|r| roots(r.kind)) {
        kinds.insert(r.kind);
        if let Action::Goto(p) = r.action
            && let Some(k) = layout.kind(p)
        {
            kinds.insert(k);
        }
    }
    kinds.extend([
        RuleKind::FinalGuard,
        RuleKind::TailAnchor,
        RuleKind::TailTransport,
        RuleKind::TailBypass,
        RuleKind::TailGuard,
    ]);
    kinds
}

/// The transport selectors that still have an observed escape: their set
/// elements stay in the table until the escapes are gone (FR-REC-2, design
/// note 7 D5). Only rules with an escape's whole shape count, and only a
/// non-zero selector: a stray rule at an escape's priority never puts an
/// element into the kill switch's transport sets (PKC-15).
pub fn escaped_transports(system: &System, layout: Layout, protocol: u8) -> BTreeSet<(u32, u32)> {
    system
        .rules
        .iter()
        .filter(|o| is_own_rule(o, layout, protocol))
        .filter_map(|o| {
            let kind = layout.kind(o.priority).filter(|&k| follows_element(k))?;
            if !has_role(layout, o) {
                return None;
            }
            element_transport(layout, kind, &o.shape.as_ref()?.0)
        })
        .filter(|&(v, m)| v != 0 && m != 0)
        .collect()
}

/// The routes of `layout`'s tables shaped like PolyWAN's, tagged with
/// `protocol`.
fn observed_routes(system: &System, layout: Layout, protocol: u8) -> BTreeSet<RouteKey> {
    Family::ALL
        .into_iter()
        .flat_map(|f| system.routes_in_tables(f, layout.tables()))
        .filter(|r| is_own_route(r, layout, protocol) && r.as_planned().is_some())
        .map(|r| r.key())
        .collect()
}

/// The removal order of a rule of `layout` (FR-REC-4): by role, each source
/// guard before its source rule.
fn removal_key(layout: Layout, o: &ObservedRule) -> impl Ord + use<> {
    let kind = layout.kind(o.priority);
    let guard_first = u8::from(kind != Some(RuleKind::SourceGuard));
    let source = o.shape.as_ref().and_then(|(s, _)| s.source);
    (
        removal_rank(kind),
        source,
        guard_first,
        o.family,
        std::cmp::Reverse(o.priority),
    )
}

/// Whether `o` has the shape that its priority's role in `layout` installs:
/// for the rules whose selectors depend only on the layout (and an id,
/// number or address), the same rule; for those whose selectors come from
/// the configuration or the running system (interfaces, transports, local
/// policies), the same action and the selectors that role uses.
pub(crate) fn has_role(layout: Layout, o: &ObservedRule) -> bool {
    use RuleKind as K;
    let (Some(kind), Some((sel, action))) = (layout.kind(o.priority), o.shape.as_ref()) else {
        return false;
    };
    let f = o.family;
    let is = |r: &Rule| o.is(r, o.protocol);
    match kind {
        K::ProbeLookup(id) => layout.path_rules(f, id).iter().any(is),
        // An overlay's pinned rule looks up the overlay's table.
        K::PinnedLookup(id) => *sel == layout.path_rules(f, id)[1].selector && matches!(action, Action::Lookup(_)),
        K::SourceLookup(id) => sel.source.is_some_and(|a| layout.source_rules(f, id, a).iter().any(is)),
        K::SourceGuard => sel.source.is_some_and(|a| is(&layout.source_guard(f, a))),
        K::SelectionLookup(s) => is(&layout.selection_rule(f, s)),
        K::InterfaceLookup => sel.oif.as_ref().is_some_and(|n| {
            let path = match action {
                Action::Lookup(t) => layout.path_of_table(*t),
                _ => None,
            };
            is(&layout.interface_rule(f, n, path))
        }),
        K::TransitionGuard => is(&layout.transition_guard(f)),
        K::TailTransport => sel.fwmark.is_some_and(|t| is(&Layout::tail_transport(f, t))),
        K::TailAnchor | K::TailBypass | K::TailGuard => Layout::tail_rules(f).iter().any(is),
        k if is_escape(k) => {
            element_transport(layout, k, sel).is_some_and(|t| layout.escape_rules(f, t).iter().any(is))
        }
        K::OverlayBypass(i) | K::OverlayDefault(i) => match (sel.fwmark, action) {
            (Some(transport), Action::Lookup(table) | Action::LookupSuppress { table, .. }) => layout
                .overlay_lookups(
                    f,
                    i,
                    Derivation {
                        transport,
                        table: *table,
                    },
                )
                .iter()
                .any(is),
            _ => false,
        },
        K::LocalPolicyLookup(_) => sel.iif_lo && matches!(action, Action::Lookup(t) if layout.is_selection_table(*t)),
        K::LocalPolicyEnd(_) => sel.iif_lo && (*action == layout.goto(578) || *action == Action::Unreachable),
        _ => layout.static_rules(f).iter().any(is),
    }
}

/// Cleanup's operations (FR-REC-4, IMPL-7) over the union of `layouts`,
/// each with its route protocol: the rules of every layout in removal
/// order, then every route; an object that two layouts share is removed
/// once, and objects tagged with another protocol are kept (FR-ROUTE-6).
/// A rule in the ranges of two layouts with one protocol is ordered by the
/// role it has in the layout whose rule it is, by its shape.
pub fn teardown(system: &System, layouts: &[(Layout, u8)]) -> Vec<Op> {
    let mut rules: Vec<(_, &ObservedRule)> = Vec::new();
    for o in &system.rules {
        let mut owners = layouts
            .iter()
            .filter(|(l, protocol)| o.protocol == *protocol && l.owns(o.priority))
            .map(|(l, _)| *l);
        let Some(first) = owners.clone().next() else {
            continue;
        };
        let layout = owners.find(|l| has_role(*l, o)).unwrap_or(first);
        rules.push((removal_key(layout, o), o));
    }
    let mut routes = BTreeSet::new();
    for &(layout, protocol) in layouts {
        for key in observed_routes(system, layout, protocol) {
            routes.insert((protocol, key));
        }
    }
    rules.sort_by(|a, b| a.0.cmp(&b.0));
    let mut ops: Vec<Op> = rules.into_iter().map(|(_, o)| Op::DeleteRule(o.clone())).collect();
    ops.extend(routes.into_iter().map(|(protocol, key)| delete(key, protocol)));
    ops
}

/// The kind of artifact a failed step concerned (FR-REC-5,
/// `polywan_apply_failures_total{kind}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureKind {
    Route,
    Rule,
    Nftables,
    Sysctl,
    /// A failed `Manager.Reload()` of a reload's handshake check (FR-GRP-2).
    Systemd,
}

impl FailureKind {
    pub const ALL: [FailureKind; 5] = [
        FailureKind::Route,
        FailureKind::Rule,
        FailureKind::Nftables,
        FailureKind::Sysctl,
        FailureKind::Systemd,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            FailureKind::Route => "route",
            FailureKind::Rule => "rule",
            FailureKind::Nftables => "nftables",
            FailureKind::Sysctl => "sysctl",
            FailureKind::Systemd => "systemd",
        }
    }
}

/// The outcome of a failed operation (FR-REC-5): the operation, its kind,
/// and for kernel operations the errno and extended acknowledgement
/// (PLAT-1); `error` is the diagnostic for the log.
#[derive(Clone, Debug)]
pub struct Failure {
    pub op: String,
    pub kind: FailureKind,
    pub error: String,
    pub errno: Option<i32>,
    pub extack: Option<String>,
    /// The route that failed, if it was a route installation (FR-DISC-7).
    pub route: Option<(Family, u32)>,
    /// No answer within the deadline: the kernel's state is unknown until
    /// observed (IMPL-4).
    pub uncertain: bool,
}

impl Failure {
    /// A failure without kernel details.
    pub fn new(op: impl Into<String>, kind: FailureKind, error: impl Into<String>) -> Failure {
        Failure {
            op: op.into(),
            kind,
            error: error.into(),
            errno: None,
            extack: None,
            route: None,
            uncertain: false,
        }
    }
}

/// Executes operations in order, stopping at the first failure (cleanup's
/// teardown, whose steps each depend on those before, FR-REC-4); applies
/// each successful mutation to `system`. Returns whether the nftables step
/// was reached (teardown has none).
pub async fn execute(
    client: &Client,
    system: &mut System,
    scope: &crate::system::Scope,
    protocol: u8,
    ops: Vec<Op>,
) -> Result<bool, Failure> {
    for op in ops {
        if matches!(op, Op::ApplyNft) {
            return Ok(true);
        }
        let (message, _) = execute_op(client, &op, protocol, None).await?;
        system.apply(scope, &message);
    }
    Ok(false)
}

/// Runs one netlink operation after its test hook, within `deadline` when
/// given; returns the message applied and whether it changed anything
/// (the kernel may answer that it was already done). A deadline reached is
/// an uncertain outcome (IMPL-4).
/// The step's test hook (AS-27, AS-36): an injected failure, and for a
/// route the removal it simulates.
async fn injected(client: &Client, op: &Op, protocol: u8) -> Result<(), String> {
    let Err(e) = crate::test_hooks::step(op) else {
        return Ok(());
    };
    if e.removes_route
        && let Op::ReplaceRoute(r) = op
    {
        // The outcome of FR-ROUTE-2's IPv6 failure after the first
        // insertion, which needs an allocation failure in the kernel: the
        // old route is gone, the new one not installed. Its deletion
        // notification is hidden from the daemon.
        let key = msg::route_delete_key(r.key(), protocol);
        if client
            .mutate(RouteNetlinkMessage::DelRoute(key), Mutation::Delete)
            .await
            .is_ok()
        {
            crate::test_hooks::hide_deletion(r.family, r.table);
        }
    }
    Err(e.message)
}

async fn execute_op(
    client: &Client,
    op: &Op,
    protocol: u8,
    deadline: Option<std::time::Duration>,
) -> Result<(RouteNetlinkMessage, bool), Failure> {
    let kind = match op {
        Op::ReplaceRoute(_) | Op::DeleteRoute { .. } => FailureKind::Route,
        Op::AddRule(_) | Op::DeleteRule(_) => FailureKind::Rule,
        Op::ApplyNft => FailureKind::Nftables,
    };
    let fail = |error: String| Failure {
        route: match op {
            Op::ReplaceRoute(r) => Some((r.family, r.table)),
            _ => None,
        },
        ..Failure::new(op.to_string(), kind, error)
    };
    injected(client, op, protocol).await.map_err(fail)?;
    let (message, mutation, tolerated) = netlink_op(op, protocol);
    let result = match deadline {
        Some(d) => match tokio::time::timeout(d, client.mutate(message.clone(), mutation)).await {
            Ok(r) => r,
            Err(_) => {
                return Err(Failure {
                    uncertain: true,
                    ..fail(format!("no answer within {} s", d.as_secs()))
                });
            }
        },
        None => client.mutate(message.clone(), mutation).await,
    };
    match result {
        Ok(()) => Ok((message, true)),
        Err(KernelError { errno, .. }) if tolerated.contains(&errno) => Ok((message, false)),
        Err(e) => Err(Failure {
            errno: Some(e.errno),
            extack: e.extack.clone(),
            ..fail(e.to_string())
        }),
    }
}

/// How long the Reconciler waits for one netlink mutation (design note 7
/// D8): reaching it means a stuck kernel.
pub const MUTATION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// The operations a batch carries at most: the State plans again between
/// batches, so that a withdrawal never waits for a long batch (IMPL-4).
pub const BATCH: usize = 32;

/// A batch of netlink operations for the Reconciler (no nftables step).
#[derive(Debug)]
pub struct Batch {
    pub seq: u64,
    pub ops: Vec<Op>,
}

/// The outcome of a batch (FR-REC-5): the operations that succeeded and
/// the failures, in order. A failed route operation does not stop the
/// route operations that follow it, since routes of different tables are
/// independent, but it stops the batch at the next other operation, which
/// may depend on it (an nftables replacement without a path's assignments
/// follows its withdrawal, PK7-D13); a failed rule operation, or an
/// uncertain outcome, stops it at once. The operations after the stop are
/// not attempted (`skipped`). `satisfied`: operations the kernel answered
/// as already done (`EEXIST`, `ENOENT`, `ESRCH`), which change nothing and
/// so are not notified: the view is read again for them (PK7-D17).
#[derive(Debug)]
pub struct Executed {
    pub seq: u64,
    pub succeeded: Vec<Op>,
    pub satisfied: Vec<Op>,
    pub failures: Vec<(Op, Failure)>,
    pub skipped: usize,
}

/// What the Reconciler's inbox takes.
pub enum Request {
    Execute(Batch),
    Token(crate::heartbeat::Token),
}

/// The Reconciler task (§12.2, design note 7 D2): executes batches in
/// order with the mutation socket, whose port id attributes PolyWAN's own
/// changes (FR-COEX-3), and hands each completion to the Observer, which
/// forwards it to the State behind the notifications of its mutations.
/// Tokens queued behind a batch are acknowledged between its operations and
/// while an operation waits for the kernel within [`MUTATION_DEADLINE`];
/// one taken while that wait is overdue is acknowledged only once the
/// operation ends (IMPL-12, Codex PK13-D4). Batches taken meanwhile wait
/// their turn.
pub async fn run(
    client: Client,
    protocol: u8,
    mut requests: tokio::sync::mpsc::Receiver<Request>,
    observer: tokio::sync::mpsc::Sender<crate::observer::Request>,
) -> Result<(), String> {
    let mut queued: std::collections::VecDeque<Batch> = std::collections::VecDeque::new();
    loop {
        crate::test_hooks::stall("reconciler").await;
        let batch = match queued.pop_front() {
            Some(b) => b,
            None => match requests.recv().await {
                Some(Request::Execute(b)) => b,
                Some(Request::Token(t)) => {
                    t.ack();
                    continue;
                }
                None => return Ok(()),
            },
        };
        let mut done = Executed {
            seq: batch.seq,
            succeeded: Vec::new(),
            satisfied: Vec::new(),
            failures: Vec::new(),
            skipped: 0,
        };
        let mut route_failed = false;
        let total = batch.ops.len();
        for (i, op) in batch.ops.into_iter().enumerate() {
            // Tokens are acknowledged between two operations; batches
            // queued meanwhile wait their turn.
            while let Ok(r) = requests.try_recv() {
                match r {
                    Request::Token(t) => t.ack(),
                    Request::Execute(b) => queued.push_back(b),
                }
            }
            let route = op.is_route();
            if route_failed && !route {
                done.skipped = total - i;
                break;
            }
            let outcome = {
                let started = std::time::Instant::now();
                let wait = async {
                    crate::test_hooks::stall("reconciler-op").await;
                    execute_op(&client, &op, protocol, Some(MUTATION_DEADLINE)).await
                };
                tokio::pin!(wait);
                let mut held = None;
                let outcome = loop {
                    tokio::select! {
                        biased;
                        o = &mut wait => break o,
                        Some(r) = requests.recv() => match r {
                            Request::Token(t) if started.elapsed() <= MUTATION_DEADLINE => t.ack(),
                            Request::Token(t) => held = Some(t),
                            Request::Execute(b) => queued.push_back(b),
                        },
                    }
                };
                if let Some(t) = held {
                    t.ack();
                }
                outcome
            };
            match outcome {
                Ok((_, true)) => done.succeeded.push(op),
                Ok((_, false)) => done.satisfied.push(op),
                Err(f) => {
                    let stops = f.uncertain || !route;
                    route_failed |= route;
                    done.failures.push((op, f));
                    if stops {
                        done.skipped = total - i - 1;
                        break;
                    }
                }
            }
        }
        if observer.send(crate::observer::Request::Fence(done)).await.is_err() {
            return Ok(());
        }
    }
}

/// The message of an operation, its flags and the errnos that mean the
/// kernel is already in the wanted state (a dump can miss or repeat
/// entries, S3).
fn netlink_op(op: &Op, protocol: u8) -> (RouteNetlinkMessage, Mutation, &'static [i32]) {
    match op {
        Op::ReplaceRoute(r) => (
            RouteNetlinkMessage::NewRoute(msg::route_message(r, protocol)),
            Mutation::Replace,
            &[],
        ),
        Op::AddRule(r) => (
            RouteNetlinkMessage::NewRule(msg::rule_message(r, protocol)),
            Mutation::Create,
            &[EEXIST],
        ),
        Op::DeleteRule(o) => (
            RouteNetlinkMessage::DelRule(o.message.clone()),
            Mutation::Delete,
            &[ENOENT],
        ),
        Op::DeleteRoute { key, protocol } => (
            RouteNetlinkMessage::DelRoute(msg::route_delete_key(*key, *protocol)),
            Mutation::Delete,
            &[ESRCH, ENOENT],
        ),
        Op::ApplyNft => unreachable!("handled by the caller"),
    }
}

#[cfg(test)]
mod tests;
