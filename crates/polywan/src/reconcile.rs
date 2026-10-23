//! Reconciler (SPEC.md §12.2): diffs the desired artifacts against the
//! observed ones and orders the operations so that every intermediate state
//! keeps the invariants (FR-REC-1 to FR-REC-5):
//!
//! 1. routes (path tables; balancing and policy tables without uplinks whose
//!    mark assignments are not installed yet), and the withdrawal of
//!    balancing and policy routes that must go;
//! 2. rule additions, guards first, then lookup rules in decreasing
//!    precedence, each source rule followed by its source guard, the final
//!    guard last;
//! 3. the nftables table, when it must change;
//! 4. routes that include the uplinks just given mark assignments;
//! 5. rule deletions in increasing precedence, each source guard before its
//!    source rule, class guards last;
//! 6. deletion of path routes.

use std::collections::BTreeSet;
use std::fmt;

use netlink_packet_route::RouteNetlinkMessage;

use crate::model::{Family, UplinkId};
use crate::netlink::msg::{self, ObservedRule};
use crate::netlink::{Client, EEXIST, ENOENT, ESRCH, KernelError, Mutation};
use crate::plan::{self, Action, Desired, Layout, Route, RouteKey, Rule, RuleKind};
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

/// The role of a rule found in PolyWAN's priority range, from its offset
/// (FR-ROUTE-3).
pub fn classify(layout: Layout, priority: u32) -> Option<RuleKind> {
    layout.kind(priority)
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
        k if k.is_guard_or_landing() => (0, 0),
        K::TransitionGuard => (0, 1),
        K::ProbeLookup(_) => (1, 0),
        K::MainBypass => (2, 0),
        K::BypassEscape => (3, 0),
        K::BypassLocal | K::BypassForeign => (3, 1),
        K::OverlayBypass(_) => (3, 2),
        K::PinnedLookup(_) => (4, 0),
        K::SourceLookup(_) | K::SourceGuard => (5, 0),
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
        _ => unreachable!("every guard and landing has rank 0"),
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

/// PolyWAN's rules as observed: tagged with its protocol, in its priority range.
pub fn observed_rules(system: &System, layout: Layout, protocol: u8) -> Vec<&ObservedRule> {
    system
        .rules
        .iter()
        .filter(|r| r.protocol == protocol && layout.priorities().contains(&r.priority))
        .collect()
}

fn route_present(system: &System, protocol: u8, r: &Route) -> bool {
    system
        .routes_in(r.family, r.table)
        .any(|o| o.protocol == protocol && o.as_planned().as_ref() == Some(r))
}

fn delete(key: RouteKey, protocol: u8) -> Op {
    Op::DeleteRoute { key, protocol }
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
}

/// Computes the ordered operations.
pub fn diff(system: &System, d: &DiffInput) -> Vec<Op> {
    let mut ops = Vec::new();
    for r in d.before_nft.routes.values() {
        if !route_present(system, d.protocol, r) {
            ops.push(Op::ReplaceRoute(r.clone()));
        }
    }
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
    // family handed back, whose paths leave the active set and every
    // selection table first (FR-REC-9).
    let first = |&(family, table, _): &RouteKey| {
        let handed_back = !d.layout.is_path_table(table) && !d.families.contains(&family);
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
    for &key in &early {
        ops.push(delete(key, d.protocol));
    }
    let observed = observed_rules(system, d.layout, d.protocol);
    let mut adds: Vec<&Rule> = d
        .desired
        .rules
        .iter()
        .filter(|r| !observed.iter().any(|o| o.is(r, d.protocol)))
        .collect();
    adds.sort_by_key(|r| {
        let source_order = u8::from(r.kind == RuleKind::SourceGuard);
        (
            install_rank(r.kind),
            r.selector.source,
            source_order,
            r.family,
            r.priority,
        )
    });
    ops.extend(adds.into_iter().cloned().map(Op::AddRule));
    if d.nft_pending {
        ops.push(Op::ApplyNft);
    }
    for (key, r) in &d.desired.routes {
        if d.before_nft.routes.get(key) != Some(r) && (early.contains(key) || !route_present(system, d.protocol, r)) {
            ops.push(Op::ReplaceRoute(r.clone()));
        }
    }
    let mut deletes: Vec<&ObservedRule> = observed
        .into_iter()
        .filter(|o| d.families.contains(&o.family) || !d.desired.rules.iter().any(|r| r.family == o.family))
        .filter(|o| !d.desired.rules.iter().any(|r| o.is(r, d.protocol)))
        .collect();
    deletes.sort_by_key(|o| removal_key(d.layout, o));
    ops.extend(deletes.into_iter().cloned().map(Op::DeleteRule));
    for key in late {
        ops.push(delete(key, d.protocol));
    }
    ops
}

/// The routes of `layout`'s tables shaped like PolyWAN's, tagged with
/// `protocol`.
fn observed_routes(system: &System, layout: Layout, protocol: u8) -> BTreeSet<RouteKey> {
    system
        .routes
        .values()
        .filter(|r| r.protocol == protocol && layout.tables().contains(&r.table) && r.as_planned().is_some())
        .map(|r| r.key())
        .collect()
}

/// The removal order of a rule of `layout` (FR-REC-4): by role, each source
/// guard before its source rule.
fn removal_key(layout: Layout, o: &ObservedRule) -> impl Ord + use<> {
    let kind = classify(layout, o.priority);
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
    let (Some(kind), Some((sel, action))) = (classify(layout, o.priority), o.shape.as_ref()) else {
        return false;
    };
    let f = o.family;
    let is = |r: &Rule| r.priority == o.priority && r.selector == *sel && r.action == *action;
    let b = layout.priority_base;
    let only_mark = |s: &plan::Selector| {
        s.fwmark.is_some()
            && *s
                == plan::Selector {
                    fwmark: s.fwmark,
                    invert: s.invert,
                    ..Default::default()
                }
    };
    match kind {
        K::ProbeLookup(id) => layout.path_rules(f, id).iter().any(is),
        // An overlay's pinned rule looks up the overlay's table.
        K::PinnedLookup(id) => {
            sel.fwmark == layout.path_rules(f, id)[1].selector.fwmark
                && only_mark(sel)
                && matches!(action, Action::Lookup(_))
        }
        K::SourceLookup(id) => sel.source.is_some_and(|a| layout.source_rules(f, id, a).iter().any(is)),
        K::SourceGuard => sel
            .source
            .is_some_and(|a| UplinkId::new(1).is_some_and(|id| layout.source_rules(f, id, a).iter().any(is))),
        K::SelectionLookup(s) => is(&layout.selection_rule(f, s)),
        K::InterfaceLookup => sel.oif.as_ref().is_some_and(|n| is(&layout.interface_rule(f, n))),
        K::TransitionGuard => is(&layout.transition_guard(f)),
        K::BypassEscape => only_mark(sel) && !sel.invert && *action == Action::Goto(b + 199),
        K::LocalEscape => only_mark(sel) && !sel.invert && *action == Action::Goto(b + 578),
        K::DefaultEscape => only_mark(sel) && !sel.invert && *action == Action::Goto(b + 601),
        K::OverlayBypass(_) => only_mark(sel) && sel.invert && matches!(action, Action::LookupSuppress { .. }),
        K::OverlayDefault(_) => only_mark(sel) && sel.invert && matches!(action, Action::Lookup(_)),
        K::LocalPolicyLookup(_) => {
            sel.iif_lo
                && matches!(action, Action::Lookup(t) if (layout.table_base + 65..layout.table_base + 96).contains(t))
        }
        K::LocalPolicyEnd(_) => sel.iif_lo && (*action == Action::Goto(b + 578) || *action == Action::Unreachable),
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
            .filter(|(l, protocol)| o.protocol == *protocol && l.priorities().contains(&o.priority))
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
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureKind::Route => "route",
            FailureKind::Rule => "rule",
            FailureKind::Nftables => "nftables",
            FailureKind::Sysctl => "sysctl",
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
        }
    }
}

/// Executes operations in order, stopping at the first failure: later
/// operations may depend on it (FR-REC-5). It stops at the nftables step
/// too, once its test hook has passed: the caller applies the table outside
/// the State task (IMPL-4) and runs the operations that follow it once the
/// application succeeded. Returns whether the nftables step was reached.
/// Successful netlink mutations are applied to the view at once; their
/// notifications are idempotent.
pub async fn execute(
    client: &Client,
    system: &mut System,
    scope: &crate::system::Scope,
    protocol: u8,
    ops: Vec<Op>,
) -> Result<bool, Failure> {
    for op in ops {
        let kind = match &op {
            Op::ReplaceRoute(_) | Op::DeleteRoute { .. } => FailureKind::Route,
            Op::AddRule(_) | Op::DeleteRule(_) => FailureKind::Rule,
            Op::ApplyNft => FailureKind::Nftables,
        };
        let fail = |error: String| Failure {
            route: match &op {
                Op::ReplaceRoute(r) => Some((r.family, r.table)),
                _ => None,
            },
            ..Failure::new(op.to_string(), kind, error)
        };
        if let Err(e) = crate::test_hooks::step(&op) {
            if e.removes_route
                && let Op::ReplaceRoute(r) = &op
            {
                // The outcome of FR-ROUTE-2's IPv6 failure after the first
                // insertion, which needs an allocation failure in the
                // kernel: the old route is gone, the new one not installed.
                // Its deletion notification is hidden from the daemon, which
                // handles notifications only after this pass.
                let key = msg::route_delete_key(r.key(), protocol);
                if client
                    .mutate(RouteNetlinkMessage::DelRoute(key), Mutation::Delete)
                    .await
                    .is_ok()
                {
                    crate::test_hooks::hide_deletion(r.family, r.table);
                }
            }
            return Err(fail(e.message));
        }
        match &op {
            Op::ApplyNft => return Ok(true),
            _ => {
                let (message, kind, tolerated) = netlink_op(&op, protocol);
                match client.mutate(message.clone(), kind).await {
                    Ok(()) => {}
                    Err(KernelError { errno, .. }) if tolerated.contains(&errno) => {}
                    Err(e) => {
                        return Err(Failure {
                            errno: Some(e.errno),
                            extack: e.extack.clone(),
                            ..fail(e.to_string())
                        });
                    }
                }
                system.apply(scope, &message);
            }
        }
    }
    Ok(false)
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
