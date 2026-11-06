//! When a path's diagnostic batch runs (SPEC.md FR-PROBE-6; design note 12
//! D8, PK12-D8): for a ready path that is `down` while every `icmp`
//! attempt of its rounds since it went `down` was lost (the round that took
//! it `down` included, at least one attempt made), 30 s after it went
//! `down`, then every 10 minutes while it stays so. Pure, with the clock
//! passed in; the prober runs the batch apart from the rounds
//! ([`crate::probe::Prober::batch`]) and its result never touches health.

use std::time::{Duration, Instant};

/// The first batch after the path went `down`.
pub const FIRST: Duration = Duration::from_secs(30);

/// The batches after it, while the path stays `down`.
pub const EVERY: Duration = Duration::from_secs(600);

/// One path's batch state for its current `down` episode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    /// `Some(true)` while every `icmp` attempt since the path went `down`
    /// was lost, `Some(false)` once one was answered, `None` before any.
    silent: Option<bool>,
    /// When the next batch may start; `None` while the path is `up`.
    next: Option<Instant>,
    /// The batch running.
    running: Option<u64>,
    /// The last batch of this episode and probing generation succeeded.
    succeeded: bool,
}

impl Batch {
    /// The path went `down` at `now`.
    pub fn down(now: Instant) -> Batch {
        Batch {
            next: Some(now + FIRST),
            ..Batch::default()
        }
    }

    /// A path `down` without an episode (warm-started `down`, or not ready
    /// at startup and then ready but `down`): one starts at `now`, for want
    /// of the moment it went `down` (Codex PK12B-C13).
    pub fn ensure_down(&mut self, now: Instant) {
        if self.next.is_none() {
            *self = Batch::down(now);
        }
    }

    /// A new probing generation: its rounds start the count again and an
    /// earlier result no longer holds (the finding clears); the schedule
    /// of the episode is kept.
    pub fn generation(&mut self) {
        *self = Batch {
            next: self.next,
            ..Batch::default()
        };
    }

    /// A completed round of the path: whether every one of its `icmp`
    /// attempts was lost, `None` without any.
    pub fn round(&mut self, all_lost: Option<bool>) {
        if let Some(lost) = all_lost {
            self.silent = Some(self.silent.unwrap_or(true) && lost);
        }
    }

    /// When the next batch is due, if one may run.
    pub fn due(&self) -> Option<Instant> {
        self.next
            .filter(|_| self.silent == Some(true) && self.running.is_none())
    }

    /// Batch `n` started at `now`.
    pub fn started(&mut self, n: u64, now: Instant) {
        self.running = Some(n);
        self.next = Some(now + EVERY);
    }

    /// Batch `n` ended: whether it was the one running (an older one, or
    /// one of another episode, is ignored).
    pub fn finished(&mut self, n: u64, succeeded: bool) -> bool {
        if self.running != Some(n) {
            return false;
        }
        self.running = None;
        self.succeeded = succeeded;
        true
    }

    /// The last batch succeeded (`ping_unanswered`, while the path stays
    /// `down` and ready).
    pub fn succeeded(&self) -> bool {
        self.succeeded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_down_path_gets_a_batch_after_30_s_then_every_10_minutes() {
        let t0 = Instant::now();
        let mut b = Batch::down(t0);
        assert_eq!(b.due(), None, "no icmp attempt yet");
        // The round that took it down, every attempt lost.
        b.round(Some(true));
        assert_eq!(b.due(), Some(t0 + FIRST));
        let t1 = t0 + FIRST;
        b.started(1, t1);
        assert_eq!(b.due(), None, "one at a time");
        assert!(!b.finished(7, true), "not the one running");
        assert!(b.finished(1, true));
        assert!(b.succeeded());
        assert_eq!(b.due(), Some(t1 + EVERY));
        b.started(2, t1 + EVERY);
        assert!(b.finished(2, false));
        assert!(!b.succeeded(), "a failed batch clears it");
    }

    #[test]
    fn an_answered_echo_or_an_up_path_stops_the_batches() {
        let t0 = Instant::now();
        let mut b = Batch::down(t0);
        b.round(Some(false));
        assert_eq!(b.due(), None, "one echo answered since down");
        b.round(Some(true));
        assert_eq!(b.due(), None, "for the whole episode");
        assert_eq!(Batch::default().due(), None, "up");
        // A path down from the start gets an episode once, never a later
        // start that would postpone it.
        let mut b = Batch::default();
        b.ensure_down(t0);
        b.round(Some(true));
        assert_eq!(b.due(), Some(t0 + FIRST));
        b.ensure_down(t0 + EVERY);
        assert_eq!(b.due(), Some(t0 + FIRST));
    }

    #[test]
    fn a_new_generation_counts_again_and_drops_the_result() {
        let t0 = Instant::now();
        let mut b = Batch::down(t0);
        b.round(Some(true));
        b.started(1, t0 + FIRST);
        b.finished(1, true);
        b.generation();
        assert!(!b.succeeded());
        assert_eq!(b.due(), None, "no round of the new generation yet");
        b.round(Some(true));
        assert_eq!(b.due(), Some(t0 + FIRST + EVERY), "the episode's schedule kept");
        // A batch of the old generation running is no longer awaited.
        let mut b = Batch::down(t0);
        b.round(Some(true));
        b.started(1, t0);
        b.generation();
        assert!(!b.finished(1, true));
    }
}
