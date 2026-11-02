//! FR-OFL-7's retirement storm (design note 11 D11; owner, 2026-11-02:
//! a sustained rate, not a burst). Offload is suspended with
//! `offload_retirement_storm` while retirements begin at more than two per
//! second on average over 30 s, and resumes once 60 s pass with at most 6.
//! Measured (session 11b-9, Linux 7.1, 6.1 and 7.0): ordinary bursts
//! coalesce into a few retirements (200 routes in one `ip -batch`: 1; 100
//! separate `ip route add`: 3–4; 30 to 100 `iptables-nft` commands: 2–4),
//! while changes spaced 0.1 s apart give one each; S8b on the Pi 4 (1 000
//! connections): one retirement per second keeps 74% of the gain, ten cost
//! more than no offload. The values are implementation values, to validate
//! on the Pi in package 19.
//!
//! While the objects are not installed (a suspension), events are counted
//! as the retirements they would have begun, batched like the scheduler's:
//! an event within [`VIRTUAL_BATCH`] of the last counted one joins it.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The window of the onset.
pub const WINDOW: Duration = Duration::from_secs(30);
/// More than this many retirements begun within [`WINDOW`] is a storm.
pub const THRESHOLD: usize = 60;
/// The quiet interval that ends a storm.
pub const QUIET: Duration = Duration::from_secs(60);
/// At most this many retirements within [`QUIET`] ends a storm.
pub const QUIET_MAX: usize = 6;
/// A would-be retirement's span while the objects are not installed: the
/// scheduler's coalescing delay and a retirement's duration (50–70 ms
/// measured on the test machines and on the Pi 4).
pub const VIRTUAL_BATCH: Duration = Duration::from_millis(20 + 60);

#[derive(Clone, Debug, Default)]
pub struct Storm {
    /// Retirements begun (or would-be ones) within the last [`QUIET`].
    begun: VecDeque<Instant>,
    /// Whether a storm holds.
    active: bool,
}

impl Storm {
    /// A retirement began at `now`.
    pub fn began(&mut self, now: Instant) {
        self.begun.push_back(now);
        self.prune(now);
    }

    /// An event that would have required a retirement, at `now`, while the
    /// objects are not installed.
    pub fn uninstalled_event(&mut self, now: Instant) {
        if self
            .begun
            .back()
            .is_some_and(|last| now.saturating_duration_since(*last) < VIRTUAL_BATCH)
        {
            return;
        }
        self.began(now);
    }

    fn prune(&mut self, now: Instant) {
        while self
            .begun
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= QUIET)
        {
            self.begun.pop_front();
        }
    }

    fn within(&self, now: Instant, span: Duration) -> usize {
        self.begun
            .iter()
            .filter(|t| now.saturating_duration_since(**t) < span)
            .count()
    }

    /// Whether a storm holds at `now`: it begins with more than
    /// [`THRESHOLD`] within [`WINDOW`] and ends once [`QUIET`] holds at
    /// most [`QUIET_MAX`]. A storm cannot end before [`QUIET`] has passed
    /// since it began, since the onset alone counted more.
    pub fn evaluate(&mut self, now: Instant) -> bool {
        self.prune(now);
        if self.active {
            self.active = self.within(now, QUIET) > QUIET_MAX;
        } else {
            self.active = self.within(now, WINDOW) > THRESHOLD;
        }
        self.active
    }

    /// When the evaluation can change without a new event: during a storm,
    /// when the oldest counted retirement leaves the quiet interval.
    pub fn next_wake(&self) -> Option<Instant> {
        if !self.active {
            return None;
        }
        self.begun.front().map(|t| *t + QUIET)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Owner, 2026-11-02: bursts of a few seconds never make a storm, a
    /// sustained rate above two per second over 30 s does.
    #[test]
    fn a_sustained_rate_is_a_storm_and_a_burst_is_not() {
        let t = Instant::now();
        let mut s = Storm::default();
        // 20 retirements within 2 s (spaced nftables changes, measured).
        for i in 0..20 {
            s.began(t + ms(100 * i));
            assert!(!s.evaluate(t + ms(100 * i)));
        }
        // Then 3 per second: the 61st within 30 s begins the storm.
        let mut s = Storm::default();
        let mut at = t;
        let mut n = 0;
        while !s.evaluate(at) {
            s.began(at);
            n += 1;
            at += ms(333);
        }
        assert_eq!(n, 61);
        assert!(at - t <= WINDOW);
        // Two per second exactly never exceeds 60 within 30 s.
        let mut s = Storm::default();
        for i in 0..200 {
            s.began(t + ms(500 * i));
            assert!(!s.evaluate(t + ms(500 * i)), "{i}");
        }
    }

    #[test]
    fn a_storm_ends_after_a_quiet_interval() {
        let t = Instant::now();
        let mut s = Storm::default();
        for i in 0..61 {
            s.began(t + ms(100 * i));
        }
        let onset = t + ms(6_000);
        assert!(s.evaluate(onset));
        assert_eq!(s.next_wake(), Some(t + QUIET));
        // Would-be retirements while suspended: one per event outside a
        // batch's span.
        s.uninstalled_event(t + ms(20_000));
        s.uninstalled_event(t + ms(20_050));
        s.uninstalled_event(t + ms(20_100));
        assert_eq!(s.within(t + ms(20_100), WINDOW), 61 + 2);
        // Still more than 6 within the last 60 s.
        assert!(s.evaluate(t + ms(59_000)));
        // The onset's retirements leave the interval: 2 remain.
        assert!(!s.evaluate(t + ms(66_100)));
        assert_eq!(s.next_wake(), None);
    }

    /// Codex PK11B-T71: a storm forgotten (offload made inactive) leaves
    /// no wake behind.
    #[test]
    fn a_forgotten_storm_has_no_wake() {
        let t = Instant::now();
        let mut s = Storm::default();
        for i in 0..61 {
            s.began(t + ms(10 * i));
        }
        assert!(s.evaluate(t + ms(1_000)));
        assert!(s.next_wake().is_some());
        s = Storm::default();
        assert_eq!(s.next_wake(), None);
        assert!(!s.evaluate(t + ms(1_000)));
    }

    #[test]
    fn seven_in_the_quiet_interval_keep_it() {
        let t = Instant::now();
        let mut s = Storm::default();
        for i in 0..61 {
            s.began(t + ms(10 * i));
        }
        assert!(s.evaluate(t + ms(1_000)));
        for i in 0..7 {
            s.uninstalled_event(t + Duration::from_secs(10 + 5 * i));
        }
        assert!(s.evaluate(t + Duration::from_secs(61)));
        assert!(!s.evaluate(t + Duration::from_secs(71)));
    }
}
