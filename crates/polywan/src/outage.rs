//! Outages (SPEC.md FR-MAIL-5, design note 13 D10, Codex PK13-D10): decided
//! by the State, whose health they follow, and told to the email notifier
//! outside the droppable event queue ([`crate::mail::Lines`]).
//!
//! An outage starts when no path of any uplink is `up` any more, or at
//! startup when, once readiness and health are initialised, no path is
//! `up` (also when no path is ready). It ends when a path of a configured
//! uplink is `up` and has completed a passed round since the outage
//! started, in this run: cold-start optimism, a warm start's checkpoint and
//! the roaming hold's return never end it. An outage recorded before a
//! restart stays open through the startup (it is handed over by the email
//! state, without a second `outage_started`).

use std::collections::{BTreeSet, VecDeque};

use tokio::sync::watch;

use crate::doc::event::OutagePath;
use crate::events::{EventBody, NewEvent};
use crate::mail::queue::{Back, Stamp, When};
use crate::mail::{Ended, Handoff, Lines};
use crate::model::Family;

/// A path as the tracker sees it: its identity, its names, its health.
#[derive(Clone, Debug)]
pub struct PathView<K> {
    pub key: K,
    pub uplink: String,
    pub family: Family,
    pub up: bool,
}

struct Open<K> {
    id: u64,
    start: Stamp,
    /// Paths that completed a passed round since the start, this run.
    passed: BTreeSet<K>,
}

/// The State's outage decisions.
pub struct Tracker<K> {
    open: Option<Open<K>>,
    next_id: u64,
    boot_id: String,
    first_pass: bool,
    recovered: u64,
    ended: VecDeque<Ended>,
    /// A recovery handed over at startup: its outage and when its window
    /// closes on this boot's clock (Codex PK13B-C15).
    restored: Option<(u64, u64)>,
    /// The paths not `up` at the last decision.
    down: Vec<String>,
    /// Something changed since the last publication.
    unpublished: bool,
    lines: watch::Sender<Lines>,
}

fn name(uplink: &str, family: Family) -> String {
    format!("{uplink} {}", family.key())
}

impl<K: Ord + Clone> Tracker<K> {
    pub fn new(boot_id: &str) -> Tracker<K> {
        Tracker {
            open: None,
            next_id: 0,
            boot_id: boot_id.to_owned(),
            first_pass: false,
            recovered: 0,
            ended: VecDeque::new(),
            restored: None,
            down: Vec::new(),
            unpublished: false,
            lines: watch::channel(Lines::default()).0,
        }
    }

    /// The email state's outage, open across the restart, and the next
    /// identifier.
    pub fn restore(&mut self, h: Handoff) {
        self.next_id = self.next_id.max(h.next_outage);
        if let Some(e) = h.recovering {
            self.restored = Some((e.id, h.recovering_until));
            self.ended.push_back(e);
        }
        if let Some((id, start)) = h.open {
            self.next_id = self.next_id.max(id + 1);
            self.open = Some(Open {
                id,
                start,
                passed: BTreeSet::new(),
            });
        }
        self.unpublished = true;
        self.publish();
    }

    pub fn subscribe(&self) -> watch::Receiver<Lines> {
        self.lines.subscribe()
    }

    /// An outage is in progress (`polywan_outage_active`), since when (by
    /// the system clock, ms).
    pub fn active(&self) -> Option<u64> {
        self.open.as_ref().map(|o| o.start.wall)
    }

    /// The paths not `up` at the last decision (`UPLINK FAMILY`), as the
    /// email notifier sees them.
    pub fn down(&self) -> Vec<String> {
        self.down.clone()
    }

    /// A round of `key` passed (FR-MAIL-3's first passed round of a run;
    /// FR-MAIL-5's end).
    pub fn round_passed(&mut self, key: &K) {
        if let Some(o) = &mut self.open {
            o.passed.insert(key.clone());
        }
        // Published with the step's decision (Codex PK13B-C4).
        if !self.first_pass {
            self.first_pass = true;
            self.unpublished = true;
        }
    }

    /// A path came back (published by the next `check`): `by_round`, a transition to `up` decided by a
    /// passed round (FR-MAIL-3's accelerated retry; never optimism or the
    /// roaming hold's return). During the window after an outage's end
    /// (`coalesce_ms`), it is one of that outage's paths back.
    pub fn came_back(&mut self, uplink: &str, family: Family, by_round: bool, now: When, coalesce_ms: u64) {
        let path = name(uplink, family);
        let boot_id = self.boot_id.clone();
        let restored = self.restored;
        if let Some(e) = self.ended.back_mut()
            && match restored {
                Some((id, until)) if id == e.id => now.boot <= until,
                _ => e.end.boot_id == boot_id && now.boot <= e.end.boot + coalesce_ms,
            }
            && !e.back.iter().any(|b| b.path == path)
            && e.back.len() < crate::mail::queue::BACK
        {
            e.back.push(Back { path, wall: now.wall });
            self.unpublished = true;
        }
        if by_round {
            self.recovered += 1;
            self.unpublished = true;
        }
    }

    /// Decides an outage's start or end from the paths' health; returns the
    /// events. Called once readiness is reached (`daemon_started` emitted),
    /// after every step's changes. `synced`: the kernel clock's state.
    ///
    /// The clocks are read only for a start or an end (`clock`: the time
    /// and the kernel clock's synchronisation), not at every step.
    pub fn check(&mut self, paths: &[PathView<K>], clock: impl Fn() -> (When, Option<bool>)) -> Vec<NewEvent> {
        let stamp = || {
            let (now, synced) = clock();
            Stamp {
                wall: now.wall,
                boot: now.boot,
                boot_id: self.boot_id.clone(),
                synced,
            }
        };
        let mut events = Vec::new();
        match &self.open {
            None if !paths.iter().any(|p| p.up) => {
                let start = stamp();
                let id = self.next_id;
                self.next_id += 1;
                let at = crate::mail::body::time(start.wall);
                events.push(NewEvent::new(
                    EventBody::OutageStarted {
                        start: Some(at.clone()),
                    },
                    format!("outage: no line is up since {at}"),
                ));
                self.open = Some(Open {
                    id,
                    start,
                    passed: BTreeSet::new(),
                });
            }
            Some(o) => {
                let ending: Vec<&PathView<K>> = paths.iter().filter(|p| p.up && o.passed.contains(&p.key)).collect();
                if !ending.is_empty() {
                    let end = stamp();
                    let (ms, _) =
                        crate::mail::body::outage_duration(&o.start, &end, crate::mail::body::build_floor_ms());
                    let back: Vec<Back> = ending
                        .iter()
                        .map(|p| Back {
                            path: name(&p.uplink, p.family),
                            wall: end.wall,
                        })
                        .collect();
                    let names: Vec<&str> = back.iter().map(|b| b.path.as_str()).collect();
                    events.push(NewEvent::new(
                        EventBody::OutageEnded {
                            start: Some(crate::mail::body::time(o.start.wall)),
                            end: Some(crate::mail::body::time(end.wall)),
                            duration_seconds: Some(ms as f64 / 1000.0),
                            paths: ending
                                .iter()
                                .map(|p| OutagePath {
                                    uplink: p.uplink.clone(),
                                    family: p.family,
                                })
                                .collect(),
                        },
                        format!(
                            "outage ended after {}: {} back",
                            crate::mail::body::duration(ms),
                            names.join(", ")
                        ),
                    ));
                    self.ended.push_back(Ended {
                        id: o.id,
                        start: o.start.clone(),
                        end,
                        back,
                    });
                    while self.ended.len() > Lines::ENDED {
                        self.ended.pop_front();
                    }
                    self.open = None;
                }
            }
            None => {}
        }
        let down: Vec<String> = paths
            .iter()
            .filter(|p| !p.up)
            .map(|p| name(&p.uplink, p.family))
            .collect();
        // Published by the caller once the step's events are queued
        // (`publish`), so that the notifier never sees an outage's end
        // before its `outage_ended` event can be read (Codex PK13B-C20).
        if self.down != down || !events.is_empty() {
            self.down = down;
            self.unpublished = true;
        }
        events
    }

    /// Publishes the whole decision at once (Codex PK13B-C4): the outage,
    /// the paths back, the triggers.
    pub fn publish(&mut self) {
        if !std::mem::take(&mut self.unpublished) {
            return;
        }
        let open = self.open.as_ref().map(|o| (o.id, o.start.clone()));
        let ended: Vec<Ended> = self.ended.iter().cloned().collect();
        let (recovered, first_pass) = (self.recovered, self.first_pass);
        self.lines.send_if_modified(|l| {
            let mut next = l.clone();
            next.open = open;
            next.ended = ended;
            next.recovered = recovered;
            next.first_pass = first_pass;
            next.down.clone_from(&self.down);
            let changed = *l != next;
            *l = next;
            changed
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<K: Ord + Clone> Tracker<K> {
        /// A step: the decision, then its publication.
        fn check_published(
            &mut self,
            paths: &[PathView<K>],
            clock: impl Fn() -> (When, Option<bool>),
        ) -> Vec<NewEvent> {
            let e = self.check(paths, clock);
            self.publish();
            e
        }
    }

    fn view(key: u8, up: bool) -> PathView<u8> {
        PathView {
            key,
            uplink: format!("u{key}"),
            family: Family::V4,
            up,
        }
    }

    fn at(ms: u64) -> When {
        When {
            boot: ms,
            wall: 1_800_000_000_000 + ms,
        }
    }

    #[test]
    fn an_outage_ends_only_after_a_passed_round_this_run() {
        let mut t: Tracker<u8> = Tracker::new("b1");
        // Cold-start optimism: up, no outage.
        assert!(t.check_published(&[view(1, true)], || (at(0), Some(true))).is_empty());
        let e = t.check_published(&[view(1, false), view(2, false)], || (at(1000), Some(true)));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].body.type_str(), "outage_started");
        // Up without a passed round since the start (a roaming hold's
        // return, a checkpoint): still an outage.
        assert!(
            t.check_published(&[view(1, true), view(2, false)], || (at(2000), Some(true)))
                .is_empty()
        );
        assert!(t.active().is_some());
        t.round_passed(&2);
        // The path that passed is not up yet.
        assert!(
            t.check_published(&[view(1, true), view(2, false)], || (at(3000), Some(true)))
                .is_empty()
        );
        let e = t.check_published(&[view(1, true), view(2, true)], || (at(4000), Some(true)));
        assert_eq!(e.len(), 1);
        match &e[0].body {
            EventBody::OutageEnded {
                duration_seconds,
                paths,
                ..
            } => {
                assert_eq!(*duration_seconds, Some(3.0));
                assert_eq!(paths.len(), 1);
                assert_eq!(paths[0].uplink, "u2");
            }
            b => panic!("{b:?}"),
        }
        assert!(t.active().is_none());
        let l = t.subscribe().borrow().clone();
        assert_eq!(l.ended.len(), 1);
        assert_eq!(l.ended[0].back[0].path, "u2 ipv4");
        assert!(l.first_pass);
        // Paths back within the window join the record, once each.
        t.came_back("u1", Family::V4, true, at(5000), 30_000);
        t.came_back("u1", Family::V4, true, at(6000), 30_000);
        t.came_back("u3", Family::V4, true, at(40_000), 30_000);
        // Published with the next step's decision, at once.
        assert_eq!(t.subscribe().borrow().recovered, 0);
        let _ = t.check_published(&[view(1, true), view(2, true)], || (at(40_000), Some(true)));
        let l = t.subscribe().borrow().clone();
        let back: Vec<&str> = l.ended[0].back.iter().map(|b| b.path.as_str()).collect();
        assert_eq!(back, ["u2 ipv4", "u1 ipv4"]);
        assert_eq!(l.recovered, 3);
    }

    #[test]
    fn a_restored_outage_stays_open_without_a_second_start() {
        let mut t: Tracker<u8> = Tracker::new("b2");
        let start = Stamp {
            wall: 1_800_000_000_000,
            boot: 5,
            boot_id: "b1".into(),
            synced: Some(true),
        };
        t.restore(Handoff {
            open: Some((7, start)),
            next_outage: 8,
            recovering: None,
            recovering_until: 0,
        });
        // No path up: no new outage, the restored one is open.
        assert!(
            t.check_published(&[view(1, false)], || (at(100), Some(true)))
                .is_empty()
        );
        assert_eq!(t.subscribe().borrow().open.as_ref().map(|o| o.0), Some(7));
        t.round_passed(&1);
        let e = t.check_published(&[view(1, true)], || (at(200), Some(true)));
        assert_eq!(e[0].body.type_str(), "outage_ended");
        // The next one takes the next identifier.
        let _ = t.check_published(&[view(1, false)], || (at(300), Some(true)));
        assert_eq!(t.subscribe().borrow().open.as_ref().map(|o| o.0), Some(8));
    }
}
