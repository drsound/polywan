//! Selections (SPEC.md §4.4), per family: the default strategy's active set
//! and the selected members of the selections policies name.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{AllDownPolicy, LastResort, Resolved};
use crate::doc::registry::SelectionReason;
use crate::model::{Family, Number, PathKey, UplinkId};
use crate::plan::PathInput;

/// A candidate: an eligible (not drained, and for the default strategy with
/// a priority) and ready path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub uplink: UplinkId,
    pub priority: u16,
    pub healthy: bool,
}

/// Applies the decision table of §4.4 (FR-SEL-1).
pub fn active_set(
    candidates: &[Candidate],
    policy: AllDownPolicy,
    previous: &BTreeSet<UplinkId>,
) -> BTreeSet<UplinkId> {
    let best_group = |pool: &mut dyn Iterator<Item = &Candidate>| -> BTreeSet<UplinkId> {
        let pool: Vec<&Candidate> = pool.collect();
        let Some(best) = pool.iter().map(|c| c.priority).min() else {
            return BTreeSet::new();
        };
        pool.iter().filter(|c| c.priority == best).map(|c| c.uplink).collect()
    };
    if candidates.iter().any(|c| c.healthy) {
        return best_group(&mut candidates.iter().filter(|c| c.healthy));
    }
    match policy {
        AllDownPolicy::Ready => best_group(&mut candidates.iter()),
        AllDownPolicy::Keep => candidates
            .iter()
            .map(|c| c.uplink)
            .filter(|u| previous.contains(u))
            .collect(),
    }
}

/// A selection's outcome in one family (§4.4, FR-SEL-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected {
    /// The index of the selected tier, if any.
    pub tier: Option<usize>,
    pub members: BTreeSet<UplinkId>,
    pub reason: SelectionReason,
}

/// Applies the strategy table of §4.4 (FR-SEL-1) to the candidates of each
/// tier; `ready` is `last_resort = "ready"`, never applied tier by tier.
pub fn selection(tiers: &[Vec<Candidate>], ready: bool) -> Selected {
    let pick = |i: usize, members: BTreeSet<UplinkId>, reason| Selected {
        tier: Some(i),
        members,
        reason,
    };
    if let Some((i, t)) = tiers.iter().enumerate().find(|(_, t)| t.iter().any(|c| c.healthy)) {
        let healthy = t.iter().filter(|c| c.healthy).map(|c| c.uplink).collect();
        return pick(i, healthy, SelectionReason::Healthy);
    }
    if ready && let Some((i, t)) = tiers.iter().enumerate().find(|(_, t)| !t.is_empty()) {
        return pick(
            i,
            t.iter().map(|c| c.uplink).collect(),
            SelectionReason::LastResortReady,
        );
    }
    Selected {
        tier: None,
        members: BTreeSet::new(),
        reason: SelectionReason::Empty,
    }
}

/// A path's candidate entry, when it is ready and not drained.
fn candidate(
    paths: &BTreeMap<PathKey, PathInput>,
    uplink: UplinkId,
    family: Family,
    priority: u16,
) -> Option<Candidate> {
    let p = paths.get(&PathKey { uplink, family })?;
    (p.ready.is_some() && !p.drained).then_some(Candidate {
        uplink,
        priority,
        healthy: p.healthy,
    })
}

/// The default strategy's candidates in `family` (§2): the uplinks with a
/// priority whose path is ready and not drained.
pub fn default_candidates(config: &Resolved, paths: &BTreeMap<PathKey, PathInput>, family: Family) -> Vec<Candidate> {
    config
        .uplinks
        .iter()
        .filter_map(|u| candidate(paths, u.id, family, u.priority?))
        .collect()
}

/// The outcome of every selection policies name, in `family`: every member
/// that enables the family, is ready and is not drained is a candidate,
/// with or without a priority (FR-SEL-2, FR-SEL-3).
pub fn selections(config: &Resolved, paths: &BTreeMap<PathKey, PathInput>, family: Family) -> Vec<(Number, Selected)> {
    config
        .selections
        .iter()
        .map(|s| {
            let tiers: Vec<Vec<Candidate>> = s
                .tiers
                .iter()
                .map(|tier| tier.iter().filter_map(|id| candidate(paths, *id, family, 0)).collect())
                .collect();
            (s.number, selection(&tiers, s.last_resort == Some(LastResort::Ready)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: u8, priority: u16, healthy: bool) -> Candidate {
        Candidate {
            uplink: UplinkId::new(id).unwrap(),
            priority,
            healthy,
        }
    }

    fn ids(v: &[u8]) -> BTreeSet<UplinkId> {
        v.iter().map(|i| UplinkId::new(*i).unwrap()).collect()
    }

    #[test]
    fn healthy_candidates_of_the_best_healthy_group() {
        let cands = [c(1, 1, false), c(2, 1, true), c(3, 1, true), c(4, 2, true)];
        assert_eq!(active_set(&cands, AllDownPolicy::Ready, &ids(&[])), ids(&[2, 3]));
        // Group 1 entirely down: group 2 takes over (AS-08).
        let cands = [c(1, 1, false), c(2, 1, false), c(4, 2, true), c(5, 3, true)];
        assert_eq!(active_set(&cands, AllDownPolicy::Keep, &ids(&[1])), ids(&[4]));
    }

    #[test]
    fn ready_policy_uses_the_best_group_regardless_of_health() {
        let cands = [c(3, 2, false), c(1, 1, false), c(2, 1, false)];
        assert_eq!(active_set(&cands, AllDownPolicy::Ready, &ids(&[3])), ids(&[1, 2]));
    }

    #[test]
    fn keep_policy_restricts_the_previous_set_to_current_candidates() {
        let cands = [c(1, 1, false), c(3, 2, false)];
        assert_eq!(active_set(&cands, AllDownPolicy::Keep, &ids(&[2, 3])), ids(&[3]));
        assert_eq!(active_set(&cands, AllDownPolicy::Keep, &ids(&[2])), ids(&[]));
    }

    #[test]
    fn no_candidate_means_an_empty_set() {
        assert!(active_set(&[], AllDownPolicy::Ready, &ids(&[1])).is_empty());
        assert!(active_set(&[], AllDownPolicy::Keep, &ids(&[1])).is_empty());
    }

    #[test]
    fn as60_strategies_follow_the_tier_table() {
        let t = |v: &[(u8, bool)]| v.iter().map(|&(id, h)| c(id, 0, h)).collect::<Vec<_>>();
        // The first tier with a healthy candidate, its healthy members only.
        let s = selection(&[t(&[(1, false)]), t(&[(2, true), (3, false), (4, true)])], false);
        assert_eq!(
            (s.tier, s.members, s.reason),
            (Some(1), ids(&[2, 4]), SelectionReason::Healthy)
        );
        // `ready` is never applied tier by tier: a later healthy tier wins.
        let s = selection(&[t(&[(1, false)]), t(&[(2, true)])], true);
        assert_eq!(s.members, ids(&[2]));
        // No healthy candidate: `ready` takes the first tier that has any.
        let s = selection(&[t(&[]), t(&[(2, false), (3, false)]), t(&[(4, false)])], true);
        assert_eq!(
            (s.tier, s.members, s.reason),
            (Some(1), ids(&[2, 3]), SelectionReason::LastResortReady)
        );
        // Otherwise none: `default` and `block` alike.
        let s = selection(&[t(&[(1, false)])], false);
        assert_eq!((s.tier, s.members.len(), s.reason), (None, 0, SelectionReason::Empty));
        assert_eq!(selection(&[t(&[])], true).reason, SelectionReason::Empty);
    }
}
