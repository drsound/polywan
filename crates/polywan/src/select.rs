//! Selections (SPEC.md §4.4), per family: the default strategy's active set
//! and the selected members of the selections policies name.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{AllDownPolicy, LastResort, Resolved};
use crate::doc::registry::SelectionReason;
use crate::model::{Family, Number, PathKey, UplinkId};
use crate::plan::PathInput;
use crate::schedule::Role;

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
            (
                s.number,
                selection(
                    &tier_candidates(paths, &s.tiers, family),
                    s.last_resort == Some(LastResort::Ready),
                ),
            )
        })
        .collect()
}

/// The candidates of each tier in `family` (members without a priority
/// included, FR-SEL-2).
fn tier_candidates(
    paths: &BTreeMap<PathKey, PathInput>,
    tiers: &[Vec<UplinkId>],
    family: Family,
) -> Vec<Vec<Candidate>> {
    tiers
        .iter()
        .map(|tier| tier.iter().filter_map(|id| candidate(paths, *id, family, 0)).collect())
        .collect()
}

/// The role of every ready path (§2, FR-PROBE-4): in use when, with its
/// health set to `up` and every other input unchanged, the default stage's
/// active set, a selection policies name (only those have a table,
/// FR-CFG-14) or the portal-login window of `portal` would use it for new
/// connections; standby otherwise. A drained path is never a candidate, so
/// it is standby; under `all_down_policy = "keep"` with every candidate
/// `down`, each one taken as `up` is the only healthy one, so every
/// candidate is in use, as in a total outage.
///
/// Computed per family rather than by one trial per path: a path taken as
/// `up` is a healthy candidate wherever it is a candidate, so the default
/// stage uses it when no healthy candidate has a better priority, and a
/// selection when it is a candidate of a tier at or before the first tier
/// with a healthy candidate (the active set's previous members and
/// `last_resort` never decide it).
pub fn roles(
    config: &Resolved,
    paths: &BTreeMap<PathKey, PathInput>,
    portal: Option<UplinkId>,
) -> BTreeMap<PathKey, Role> {
    let mut in_use: BTreeSet<PathKey> = BTreeSet::new();
    for family in Family::ALL {
        let defaults = default_candidates(config, paths, family);
        let best_healthy = defaults.iter().filter(|c| c.healthy).map(|c| c.priority).min();
        in_use.extend(
            defaults
                .iter()
                .filter(|c| best_healthy.is_none_or(|best| c.priority <= best))
                .map(|c| PathKey {
                    uplink: c.uplink,
                    family,
                }),
        );
        for s in &config.selections {
            let tiers = tier_candidates(paths, &s.tiers, family);
            let first_healthy = tiers.iter().position(|t| t.iter().any(|c| c.healthy));
            let reached = first_healthy.map_or(tiers.len(), |i| i + 1);
            in_use.extend(tiers[..reached].iter().flatten().map(|c| PathKey {
                uplink: c.uplink,
                family,
            }));
        }
    }
    paths
        .iter()
        .filter(|(_, p)| p.ready.is_some())
        .map(|(key, _)| {
            let used = portal == Some(key.uplink) || in_use.contains(key);
            (*key, if used { Role::InUse } else { Role::Standby })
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

    /// The definition of [`roles`], one trial per path: the oracle of
    /// [`roles_by_family_match_the_trial_per_path`].
    fn roles_by_trial(
        config: &Resolved,
        paths: &BTreeMap<PathKey, PathInput>,
        previous: &BTreeMap<Family, BTreeSet<UplinkId>>,
        portal: Option<UplinkId>,
    ) -> BTreeMap<PathKey, Role> {
        let empty = BTreeSet::new();
        paths
            .iter()
            .filter(|(_, p)| p.ready.is_some())
            .map(|(key, _)| {
                let mut taken_up = paths.clone();
                taken_up.get_mut(key).expect("a key of paths").healthy = true;
                let in_use = portal == Some(key.uplink)
                    || active_set(
                        &default_candidates(config, &taken_up, key.family),
                        config.routing.all_down_policy,
                        previous.get(&key.family).unwrap_or(&empty),
                    )
                    .contains(&key.uplink)
                    || selections(config, &taken_up, key.family)
                        .iter()
                        .any(|(_, s)| s.members.contains(&key.uplink));
                (*key, if in_use { Role::InUse } else { Role::Standby })
            })
            .collect()
    }

    const ROLES: &str = r#"
[routing]
all_down_policy = "POLICY"
[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
[[uplink]]
name = "b"
interface = "wanb"
priority = 2
[uplink.ipv4]
[[uplink]]
name = "c"
interface = "wanc"
[uplink.ipv4]
[[uplink]]
name = "d"
interface = "wand"
[uplink.ipv4]
[[strategy]]
name = "a-then-c"
tiers = [["a"], ["c"]]
[[policy]]
name = "voip"
protocol = "udp"
destination_port = 5060
strategy = "a-then-c"
"#;

    /// Uplinks a, b, c, d of [`ROLES`] with their health and drain.
    fn inputs(paths: &[(u8, bool, bool)]) -> BTreeMap<PathKey, PathInput> {
        paths
            .iter()
            .map(|&(id, healthy, drained)| {
                let key = PathKey {
                    uplink: UplinkId::new(id).unwrap(),
                    family: Family::V4,
                };
                let ready = crate::plan::ReadyPath {
                    ifindex: 10 + u32::from(id),
                    gateway: None,
                    onlink: false,
                    source: std::net::Ipv4Addr::new(192, 0, 2, id).into(),
                };
                let input = PathInput {
                    ready: Some(ready),
                    local_addresses: BTreeSet::new(),
                    healthy,
                    drained,
                };
                (key, input)
            })
            .collect()
    }

    fn in_use(policy: &str, paths: &[(u8, bool, bool)], portal: Option<u8>) -> Vec<u8> {
        let cfg = crate::config::resolved(&ROLES.replace("POLICY", policy));
        let paths = inputs(paths);
        let portal = portal.map(|id| UplinkId::new(id).unwrap());
        roles(&cfg, &paths, portal)
            .into_iter()
            .filter(|(_, r)| *r == Role::InUse)
            .map(|(k, _)| k.uplink.get())
            .collect()
    }

    /// A small deterministic generator (xorshift64*), so that failures replay.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
        }

        fn chance(&mut self, percent: u64) -> bool {
            self.below(100) < percent
        }
    }

    /// Six uplinks of both families, some without a priority, and up to
    /// three strategies of random tiers, each named by a policy.
    fn random_roles_config(r: &mut Rng) -> String {
        let policy = if r.chance(50) { "ready" } else { "keep" };
        let mut t = format!("[routing]\nall_down_policy = \"{policy}\"\n[[downlink]]\ninterface = \"lan\"\n");
        for i in 0..6 {
            t += &format!("[[uplink]]\nname = \"u{i}\"\ninterface = \"wan{i}\"\n");
            if r.chance(70) {
                t += &format!("priority = {}\n", 1 + r.below(3));
            }
            t += "[uplink.ipv4]\n[uplink.ipv6]\nnat = \"none\"\n";
        }
        for s in 0..r.below(4) {
            let mut members: Vec<u64> = (0..6).filter(|_| r.chance(50)).collect();
            if members.is_empty() {
                members.push(r.below(6));
            }
            let mut tiers: Vec<Vec<String>> = vec![Vec::new()];
            for m in members {
                if !tiers.last().unwrap().is_empty() && r.chance(40) {
                    tiers.push(Vec::new());
                }
                tiers.last_mut().unwrap().push(format!("\"u{m}\""));
            }
            let tiers: Vec<String> = tiers.iter().map(|t| format!("[{}]", t.join(", "))).collect();
            let last_resort = if r.chance(50) { "ready" } else { "block" };
            t += &format!(
                "[[strategy]]\nname = \"s{s}\"\ntiers = [{}]\nlast_resort = \"{last_resort}\"\n",
                tiers.join(", ")
            );
            t += &format!(
                "[[policy]]\nname = \"p{s}\"\nprotocol = \"udp\"\ndestination_port = {}\nstrategy = \"s{s}\"\n",
                5060 + s
            );
        }
        t
    }

    /// The roles computed per family are those of one trial per path (the
    /// definition), on random configurations, readiness, health, drains,
    /// previous active sets and portal windows.
    #[test]
    fn roles_by_family_match_the_trial_per_path() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..200 {
            let text = random_roles_config(&mut r);
            let cfg = crate::config::resolved(&text);
            for _ in 0..20 {
                let mut paths = BTreeMap::new();
                for id in 1..=6u8 {
                    for family in Family::ALL {
                        if !r.chance(80) {
                            continue;
                        }
                        let source: std::net::IpAddr = match family {
                            Family::V4 => std::net::Ipv4Addr::new(192, 0, 2, id).into(),
                            Family::V6 => std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(id)).into(),
                        };
                        let ready = r.chance(85).then_some(crate::plan::ReadyPath {
                            ifindex: 10 + u32::from(id),
                            gateway: None,
                            onlink: false,
                            source,
                        });
                        let input = PathInput {
                            ready,
                            local_addresses: BTreeSet::new(),
                            healthy: r.chance(50),
                            drained: r.chance(15),
                        };
                        paths.insert(
                            PathKey {
                                uplink: UplinkId::new(id).unwrap(),
                                family,
                            },
                            input,
                        );
                    }
                }
                let previous: BTreeMap<Family, BTreeSet<UplinkId>> = Family::ALL
                    .into_iter()
                    .map(|f| {
                        (
                            f,
                            (1..=6u8)
                                .filter(|_| r.chance(30))
                                .map(|i| UplinkId::new(i).unwrap())
                                .collect(),
                        )
                    })
                    .collect();
                let portal = r.chance(20).then(|| UplinkId::new(1 + r.below(6) as u8).unwrap());
                assert_eq!(
                    roles(&cfg, &paths, portal),
                    roles_by_trial(&cfg, &paths, &previous, portal),
                    "{text}\n{paths:?}\n{previous:?}\n{portal:?}"
                );
            }
        }
    }

    /// FR-PROBE-4's consequences of the role (AS-80): the best line in use
    /// and a lower priority standby; a line without priority standby unless
    /// a selection with a table would use it; a `down` line that would be
    /// used if healthy in use; a drained line standby; every candidate in
    /// use under `"keep"` with every candidate `down` and in a total
    /// outage; the portal window's line in use.
    #[test]
    fn as80_roles_follow_the_selections_with_the_path_taken_as_up() {
        let all = |a, b, c, d| [(1, a, false), (2, b, false), (3, c, false), (4, d, false)];
        assert_eq!(in_use("ready", &all(true, true, true, true), None), [1]);
        assert_eq!(in_use("ready", &all(false, true, true, true), None), [1, 2, 3]);
        assert_eq!(in_use("ready", &all(false, false, false, false), None), [1, 2, 3]);
        assert_eq!(in_use("keep", &all(false, false, false, false), None), [1, 2, 3]);
        assert_eq!(in_use("ready", &all(true, true, true, true), Some(4)), [1, 4]);
        let drained = [(1, true, true), (2, true, false), (3, true, false), (4, true, false)];
        assert_eq!(
            in_use("ready", &drained, None),
            [2, 3],
            "a drained, c its strategy's next tier"
        );
        let not_ready = in_use("ready", &all(true, true, true, true)[1..], None);
        assert_eq!(not_ready, [2, 3], "a not ready has no role");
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
