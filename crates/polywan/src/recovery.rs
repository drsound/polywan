//! UDP recovery's decision and scheduling (FR-UDP-1 to FR-UDP-3, design
//! note 10 D5, D7, D8): which failed paths are due for an evaluation, and
//! with which H and D, from the routing state already applied. Pure: the
//! State gives the clock, the paths' health and the applied snapshot; the
//! evaluation itself runs in the conntrack lane ([`crate::flows::recover`]).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::time::Instant;

use crate::applied;
use crate::model::{Family, PathKey, UplinkId};
use crate::netlink::conntrack::{BIT_F, BIT_R, Entry, IPPROTO_UDP};
use crate::overlay::Coverage;
use crate::plan::NextHop;

/// FR-UDP-1's fixed delay.
pub const DELAY: Duration = Duration::from_secs(15);

/// A failed evaluation is tried again after this (its counts are logged).
pub const RETRY: Duration = Duration::from_secs(10);

/// FR-UDP-3's D: whether the default stage, as installed, gives the
/// entries that fell through to it (F) a usable path other than the
/// failed one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fallthrough {
    No,
    Yes,
    /// During a portal-login window with the kill switch on: only for
    /// entries without a member bit (a window's own W is none).
    Unclaimed,
}

/// What the default stage shows for one family, from the applied
/// snapshot, in its order (FR-UDP-3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stage {
    /// The uplink of a portal-login window whose element, route and lookup
    /// are installed for the family.
    pub portal: Option<UplinkId>,
    /// A portal-login window is open for the family and its lookup and a
    /// route installed, but no hop is the open window's line (PK10-R16,
    /// F12): the stage gives no known usable path.
    pub portal_unknown: bool,
    /// What the overlays whose default-stage lookup is installed cover
    /// together through their interfaces.
    pub overlays: Coverage,
    /// The VPN default holds a route for the family and its rule is
    /// installed.
    pub vpn_default: bool,
    /// The installed balancing route's members, while its lookup is
    /// installed.
    pub balancing: BTreeSet<UplinkId>,
}

/// The installed default stage of `family` in `routing`. `uplink_of` names
/// a next hop's uplink; `overlay_interface` gives the interface of the
/// overlay whose table a default-stage lookup names.
pub fn stage(
    family: Family,
    routing: &applied::Routing,
    uplink_of: impl Fn(&NextHop) -> Option<UplinkId>,
    overlay_interface: impl Fn(u32) -> Option<u32>,
    coverage: impl FnOnce(Vec<(u32, u32)>) -> Coverage,
) -> Stage {
    let Some(f) = routing.families.get(&family) else {
        return Stage::default();
    };
    let open = |name: &str| {
        routing
            .windows
            .as_ref()
            .and_then(|w| w.get(name))
            .is_some_and(|w| w.iter().any(|(wf, _)| *wf == family))
    };
    let installed = f.portal_rule && !f.portal.is_empty();
    let portal = installed
        .then(|| {
            f.portal
                .iter()
                .filter_map(&uplink_of)
                .find(|u| open(&crate::nft::portal_set(*u)))
        })
        .flatten();
    let any_window = || {
        routing.windows.as_ref().is_some_and(|w| {
            w.iter()
                .any(|(name, v)| name.starts_with("portal_") && v.iter().any(|(wf, _)| *wf == family))
        })
    };
    // A window open while no installed hop's line has one (an unknown
    // line, or a route left for another line): no known usable path
    // (PK10-R16, F12).
    let portal_unknown = portal.is_none() && installed && any_window();
    let overlays = f
        .overlays
        .iter()
        .filter(|o| !o.bypass)
        .filter_map(|o| Some((o.table, overlay_interface(o.table)?)))
        .collect();
    Stage {
        portal,
        portal_unknown,
        overlays: coverage(overlays),
        vpn_default: f.vpn_default_rule && !f.vpn_default.is_empty(),
        balancing: if f.balancing_rule {
            f.balancing.iter().filter_map(&uplink_of).collect()
        } else {
            BTreeSet::new()
        },
    }
}

/// FR-UDP-3's D for failed uplink `p`, with H `healthy`.
pub fn decide(p: UplinkId, stage: &Stage, healthy: &BTreeSet<UplinkId>, kill_switch: bool) -> Fallthrough {
    let yes = |b: bool| if b { Fallthrough::Yes } else { Fallthrough::No };
    if let Some(u) = stage.portal {
        return match (u != p && healthy.contains(&u), kill_switch) {
            (false, _) => Fallthrough::No,
            (true, false) => Fallthrough::Yes,
            (true, true) => Fallthrough::Unclaimed,
        };
    }
    if stage.portal_unknown {
        return Fallthrough::No;
    }
    match stage.overlays {
        Coverage::WholeFamily => return Fallthrough::Yes,
        Coverage::Partial => return Fallthrough::No,
        Coverage::None => {}
    }
    if stage.vpn_default || kill_switch {
        return Fallthrough::No;
    }
    yes(stage.balancing.iter().any(|u| *u != p && healthy.contains(u)))
}

/// FR-UDP-3's deletion test, for an entry of an evaluated family that
/// carries the failed path's value: UDP, default zone, R, no destination
/// NAT, no helper, not expected, and (M ∩ H ≠ ∅, or F and D).
pub fn deletes(e: &Entry, healthy: &BTreeSet<UplinkId>, d: Fallthrough) -> bool {
    let Some(l) = e.labels.filter(|l| l.has(BIT_R)) else {
        return false;
    };
    let mut members = l.members().filter_map(UplinkId::new).peekable();
    let claimed = members.peek().is_some();
    e.original.protocol == IPPROTO_UDP
        && e.movable()
        && (members.any(|m| healthy.contains(&m))
            || l.has(BIT_F)
                && match d {
                    Fallthrough::Yes => true,
                    Fallthrough::Unclaimed => !claimed,
                    Fallthrough::No => false,
                })
}

/// The H and D an evaluation used, and whether it may delete: not when
/// every path of the family is unhealthy (FR-UDP-3; it still counts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    pub healthy: BTreeSet<UplinkId>,
    pub fallthrough: Fallthrough,
    pub delete: bool,
}

/// A path a reload removed (its uplink, or that family on it): evaluated
/// without the delay, once its artifacts are gone (FR-UDP-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removed {
    /// The uplink's name, its binding's key.
    pub uplink: String,
    /// Its interface's index when it was removed.
    pub ifindex: Option<u32>,
}

/// One failed path.
#[derive(Clone, Debug)]
pub struct Failed {
    /// When the failure started (FR-UDP-1's cause) or the reload removed
    /// the path.
    pub start: Instant,
    pub removed: Option<Removed>,
    /// The first desired generation planned after the start: its
    /// application includes the failure's updates (PK10-D6).
    pub target: Option<u64>,
    /// What the last completed evaluation used: another one runs when they
    /// change.
    pub judged: Option<Judged>,
    /// After a failed evaluation, when it is tried again.
    pub retry: Option<Instant>,
    /// Entries refused as accelerated, awaiting the next evaluation
    /// (PLAT-6, the status).
    pub refused: u64,
}

impl Failed {
    fn new(start: Instant, removed: Option<Removed>) -> Failed {
        Failed {
            start,
            removed,
            target: None,
            judged: None,
            retry: None,
            refused: 0,
        }
    }

    /// When the delay ends: at once for a removal.
    pub fn delay_end(&self) -> Instant {
        if self.removed.is_some() {
            self.start
        } else {
            self.start + DELAY
        }
    }
}

/// The failed paths of FR-UDP-1.
#[derive(Debug, Default)]
pub struct Scheduler {
    pub failed: BTreeMap<PathKey, Failed>,
}

impl Scheduler {
    /// A configured path's cause: `since` while it holds. Returns whether
    /// the path left the failed set (recovered): its queued or running
    /// work is cancelled.
    pub fn observe(&mut self, key: PathKey, since: Option<Instant>) -> bool {
        match (since, self.failed.get(&key)) {
            // Configured again after a removal: no longer removed.
            (_, Some(f)) if f.removed.is_some() => {
                self.failed.remove(&key);
                if let Some(s) = since {
                    self.failed.insert(key, Failed::new(s, None));
                }
                true
            }
            (Some(s), None) => {
                self.failed.insert(key, Failed::new(s, None));
                false
            }
            (None, Some(_)) => {
                self.failed.remove(&key);
                true
            }
            (Some(_), Some(_)) | (None, None) => false,
        }
    }

    /// A reload removed the path at `now`.
    pub fn removed(&mut self, key: PathKey, removed: Removed, now: Instant) {
        self.failed.insert(key, Failed::new(now, Some(removed)));
    }

    /// A pass planned `generation`: it saw every failure observed so far
    /// (a probe round's before the pass, a readiness loss in its
    /// discovery), so those without a target wait for it.
    pub fn planned(&mut self, generation: u64) {
        for f in self.failed.values_mut() {
            f.target.get_or_insert(generation);
        }
    }

    /// A reload: every failed path is evaluated again (FR-UDP-1).
    pub fn reloaded(&mut self) {
        for f in self.failed.values_mut() {
            f.judged = None;
        }
    }

    /// The failed paths whose delay has passed and whose failure's updates
    /// are applied (`applied`, the applied generation), not waiting for a
    /// retry.
    pub fn due(&self, now: Instant, applied: u64) -> impl Iterator<Item = (&PathKey, &Failed)> {
        self.failed.iter().filter(move |(_, f)| {
            now >= f.delay_end() && f.target.is_some_and(|t| applied >= t) && f.retry.is_none_or(|r| now >= r)
        })
    }

    /// When a delay or a retry ends next after `last_pass`, the last pass's
    /// start: one that ended since then, even before now, is still owed a
    /// pass (an inbox item handled at its end, such as the failed path's
    /// own probe round aligned with it, starts none).
    pub fn next_wake(&self, last_pass: Instant) -> Option<Instant> {
        self.failed
            .values()
            .flat_map(|f| [Some(f.delay_end()), f.retry])
            .flatten()
            .filter(|t| *t > last_pass)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::conntrack::BIT_W;
    use crate::netlink::conntrack::{Labels, Ports, Tuple};

    fn id(n: u8) -> UplinkId {
        UplinkId::new(n).unwrap()
    }

    fn ids(v: &[u8]) -> BTreeSet<UplinkId> {
        v.iter().map(|n| id(*n)).collect()
    }

    /// FR-UDP-3's D over synthetic default stages, in its order.
    #[test]
    fn the_default_stage_decides_in_its_order() {
        let a = id(1);
        let healthy = ids(&[2, 3]);
        let balancing = |v: &[u8]| Stage {
            balancing: ids(v),
            ..Stage::default()
        };
        assert_eq!(decide(a, &balancing(&[1, 2]), &healthy, false), Fallthrough::Yes);
        assert_eq!(decide(a, &balancing(&[1]), &healthy, false), Fallthrough::No, "only p");
        let unknown = Stage {
            portal_unknown: true,
            ..balancing(&[1, 2])
        };
        assert_eq!(
            decide(a, &unknown, &healthy, false),
            Fallthrough::No,
            "a portal stage of no known line"
        );
        assert_eq!(
            decide(a, &balancing(&[1, 4]), &healthy, false),
            Fallthrough::No,
            "all_down_policy = ready: a member that is not healthy"
        );
        assert_eq!(
            decide(a, &balancing(&[1, 2]), &healthy, true),
            Fallthrough::No,
            "kill switch"
        );
        let vpn = Stage {
            vpn_default: true,
            ..balancing(&[1, 2])
        };
        assert_eq!(
            decide(a, &vpn, &healthy, false),
            Fallthrough::No,
            "balancing behind a VPN default"
        );
        let whole = Stage {
            overlays: Coverage::WholeFamily,
            ..vpn.clone()
        };
        assert_eq!(decide(a, &whole, &healthy, true), Fallthrough::Yes, "overlays first");
        let partial = Stage {
            overlays: Coverage::Partial,
            ..balancing(&[1, 2])
        };
        assert_eq!(
            decide(a, &partial, &healthy, false),
            Fallthrough::No,
            "partial coverage"
        );
        let portal = |u: u8| Stage {
            portal: Some(id(u)),
            ..whole.clone()
        };
        assert_eq!(decide(a, &portal(2), &healthy, false), Fallthrough::Yes);
        assert_eq!(decide(a, &portal(2), &healthy, true), Fallthrough::Unclaimed);
        assert_eq!(
            decide(a, &portal(1), &healthy, false),
            Fallthrough::No,
            "the portal is p"
        );
        assert_eq!(
            decide(a, &portal(4), &healthy, false),
            Fallthrough::No,
            "an unhealthy portal"
        );
    }

    fn entry(labels: &[u8]) -> Entry {
        let t = Tuple {
            src: "192.168.1.20".parse().unwrap(),
            dst: "198.51.100.7".parse().unwrap(),
            protocol: IPPROTO_UDP,
            ports: Ports::Ports { src: 5000, dst: 53 },
        };
        Entry::for_tests(
            t,
            9,
            0x0100_0000,
            (!labels.is_empty()).then(|| Labels::of(labels.iter().copied())),
        )
    }

    /// FR-UDP-3's formula: (M ∩ H ≠ ∅, or F and D), with R and the
    /// exclusions.
    #[test]
    fn the_predicate_follows_the_formula() {
        let h = ids(&[2]);
        let (r, f) = (BIT_R, BIT_F);
        let yes = |l: &[u8], d| deletes(&entry(l), &h, d);
        assert!(yes(&[r, 64 + 1, 64 + 2], Fallthrough::No), "a healthy member");
        assert!(!yes(&[r, 64 + 1, 64 + 3], Fallthrough::No), "no healthy member");
        assert!(!yes(&[64 + 2], Fallthrough::Yes), "M without R");
        assert!(!yes(&[], Fallthrough::Yes), "no labels");
        assert!(yes(&[r, f], Fallthrough::Yes), "F and D");
        assert!(!yes(&[r, f], Fallthrough::No));
        assert!(yes(&[r, f], Fallthrough::Unclaimed), "unclaimed");
        assert!(!yes(&[r, f, 64 + 3], Fallthrough::Unclaimed), "claimed by a policy");
        assert!(
            yes(&[r, f, BIT_W], Fallthrough::Unclaimed),
            "a portal window's W is no member bit"
        );
        assert!(yes(&[r, f, 64 + 2], Fallthrough::Unclaimed), "its member is healthy");
        assert!(yes(&[r, f, 5, 62], Fallthrough::Yes), "foreign bits");
        let mut e = entry(&[r, f]);
        e.status = 1 << 5;
        assert!(!deletes(&e, &h, Fallthrough::Yes), "destination NAT");
        let mut e = entry(&[r, f]);
        e.helper = Some("sip".into());
        assert!(!deletes(&e, &h, Fallthrough::Yes), "a helper");
        let mut e = entry(&[r, f]);
        e.master = true;
        assert!(!deletes(&e, &h, Fallthrough::Yes), "expected");
        let mut e = entry(&[r, f]);
        e.zone = 3;
        assert!(!deletes(&e, &h, Fallthrough::Yes), "a zone");
        let mut e = entry(&[r, f]);
        e.original.protocol = 6;
        assert!(!deletes(&e, &h, Fallthrough::Yes), "TCP");
    }

    /// FR-UDP-1 with a fake clock: the delay, the target generation, the
    /// cancellation on recovery, the removal without delay, the retry.
    #[test]
    fn the_scheduler_waits_for_the_delay_and_the_updates() {
        let t0 = Instant::now();
        let key = PathKey {
            uplink: id(1),
            family: Family::V4,
        };
        let mut s = Scheduler::default();
        assert!(!s.observe(key, Some(t0)));
        assert!(
            !s.observe(key, Some(t0 + Duration::from_secs(3))),
            "the first start stays"
        );
        assert_eq!(s.failed[&key].start, t0);
        let due = |s: &Scheduler, now, applied| s.due(now, applied).count();
        assert_eq!(due(&s, t0 + DELAY, 9), 0, "no pass planned since the failure");
        s.planned(5);
        s.planned(6);
        assert_eq!(s.failed[&key].target, Some(5), "the first pass after the failure");
        assert_eq!(due(&s, t0 + DELAY - Duration::from_millis(1), 5), 0, "within the delay");
        assert_eq!(due(&s, t0 + DELAY, 4), 0, "the failure's updates not applied");
        assert_eq!(due(&s, t0 + DELAY, 6), 1);
        assert_eq!(s.next_wake(t0), Some(t0 + DELAY));
        s.failed.get_mut(&key).unwrap().retry = Some(t0 + DELAY + RETRY);
        assert_eq!(due(&s, t0 + DELAY, 6), 0, "waiting for the retry");
        assert_eq!(s.next_wake(t0 + DELAY), Some(t0 + DELAY + RETRY));
        // A delay that ended after the last pass but before now (the loop
        // handled an item at its end) still wakes the loop, at once; once a
        // pass has seen it, it no longer does.
        s.failed.get_mut(&key).unwrap().retry = None;
        assert_eq!(s.next_wake(t0 + DELAY - Duration::from_millis(1)), Some(t0 + DELAY));
        assert_eq!(s.next_wake(t0 + DELAY), None);
        assert!(s.observe(key, None), "recovered: cancelled");
        assert!(s.failed.is_empty());
        let now = t0 + Duration::from_secs(60);
        let removed = Removed {
            uplink: "a".into(),
            ifindex: Some(4),
        };
        s.removed(key, removed, now);
        s.planned(7);
        assert_eq!(due(&s, now, 7), 1, "a removal has no delay");
        s.failed.get_mut(&key).unwrap().judged = Some(Judged {
            healthy: ids(&[2]),
            fallthrough: Fallthrough::Yes,
            delete: true,
        });
        s.reloaded();
        assert_eq!(s.failed[&key].judged, None, "a reload evaluates again");
        assert!(s.observe(key, None), "configured again");
        assert!(s.failed.is_empty());
    }
}
