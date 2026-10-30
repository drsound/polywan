//! FR-OFL-5's retirement scheduler (design note 11 D5, owned by the State,
//! pure): events form batches; a batch begins 20 ms after its first event
//! when nothing runs, never postponed by later events; events that arrive
//! while a retirement runs form the next batch, which begins as soon as the
//! running one completes. A whole-table replacement that carries the
//! offload objects is itself a retirement (FR-OFL-2): it covers the events
//! assigned before its dispatch, and only those (Codex PK11-D3). The
//! batch's cause is its first event's (FR-MET-2). FR-OFL-10's periodic
//! retirement is due 6 hours after the last successful one.
//!
//! The State dispatches a retirement only when nothing is in flight on the
//! nftables lane (FR-OFL-5 as amended: a batch whose 20 ms elapse during
//! another of PolyWAN's applications begins when that one completes), so
//! at most one retirement or replacement runs at a time.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The coalescing delay of FR-OFL-5.
pub const COALESCE: Duration = Duration::from_millis(20);

/// FR-OFL-10's interval: a workaround for a kernel defect (F3b, BL-32),
/// to be removed when every supported kernel has the fix.
pub const PERIODIC: Duration = Duration::from_secs(6 * 3600);

/// What began a batch (FR-MET-2's causes of
/// `polywan_offload_retirements_total`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// A reload, or the kill switch's enablement.
    Config,
    /// PolyWAN's own route and rule changes, its local-network and other
    /// per-packet set elements, and the conntrack deletions of UDP
    /// recovery and the reset (FR-UDP-4).
    Routing,
    /// Routes, rules or nexthops of other software, re-reads included.
    ForeignRouting,
    /// nftables changes of other software.
    Ruleset,
    /// Neighbour and forwarding-database changes.
    Neighbour,
    Link,
    /// Startup and adoption.
    Startup,
    /// Resynchronisation and lost notifications.
    Resync,
    Periodic,
}

impl Cause {
    pub const ALL: [Cause; 9] = [
        Cause::Config,
        Cause::Routing,
        Cause::ForeignRouting,
        Cause::Ruleset,
        Cause::Neighbour,
        Cause::Link,
        Cause::Startup,
        Cause::Resync,
        Cause::Periodic,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Cause::Config => "config",
            Cause::Routing => "routing",
            Cause::ForeignRouting => "foreign_routing",
            Cause::Ruleset => "ruleset",
            Cause::Neighbour => "neighbour",
            Cause::Link => "link",
            Cause::Startup => "startup",
            Cause::Resync => "resync",
            Cause::Periodic => "periodic",
        }
    }
}

/// Pending events: the first one's time and cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Batch {
    first: Instant,
    cause: Cause,
    /// Formed while a retirement ran: it begins at that one's completion,
    /// without a further coalescing delay.
    immediate: bool,
}

/// The retirement or replacement in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Running {
    cause: Cause,
    /// The batch it covers, put back when it fails.
    batch: Option<Batch>,
}

/// The completed retirements (FR-API-6, FR-MET-2): count per cause of the
/// successful ones, the last one's cause, time and outcome, and the time of
/// the last successful one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub by_cause: BTreeMap<Cause, u64>,
    pub last: Option<(Cause, std::time::SystemTime, bool)>,
    pub last_success: Option<std::time::SystemTime>,
}

/// The scheduler.
#[derive(Clone, Debug, Default)]
pub struct Retirements {
    pending: Option<Batch>,
    running: Option<Running>,
    /// The monotonic time of the last successful retirement (FR-OFL-10);
    /// `None` before the first.
    last_success: Option<Instant>,
    counts: Counts,
    /// Retirements begun, failed attempts included and a retry not counted
    /// twice: the storm window's counting point (D11, package 11b).
    begun: u64,
}

impl Retirements {
    /// An event that requires a retirement (FR-OFL-5) at `now`. Without
    /// installed offload objects it is not a retirement: nothing is
    /// scheduled (the storm window of D11 counts it in 11b).
    pub fn event(&mut self, cause: Cause, now: Instant, installed: bool) {
        if !installed {
            return;
        }
        if self.pending.is_none() {
            self.pending = Some(Batch {
                first: now,
                cause,
                immediate: self.running.is_some(),
            });
        }
    }

    /// When the pending batch begins, if nothing runs: its first event plus
    /// [`COALESCE`] (immediate for a batch formed during a retirement). A
    /// running retirement's completion wakes the State itself.
    pub fn deadline(&self) -> Option<Instant> {
        if self.running.is_some() {
            return None;
        }
        self.pending
            .map(|b| if b.immediate { b.first } else { b.first + COALESCE })
    }

    /// Whether the pending batch begins at `now` (nothing running).
    pub fn due(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|d| now >= d)
    }

    /// The periodic retirement's time (FR-OFL-10): 6 hours after the last
    /// successful one; `None` before the first, or while a batch is pending
    /// or running (it retires anyway).
    pub fn next_periodic(&self) -> Option<Instant> {
        if self.pending.is_some() || self.running.is_some() {
            return None;
        }
        self.last_success
            .map(|t| t + crate::test_hooks::offload_periodic(PERIODIC))
    }

    /// The periodic retirement's event, when its time has come.
    pub fn periodic(&mut self, now: Instant) {
        if self.next_periodic().is_some_and(|t| now >= t) {
            self.event(Cause::Periodic, now, true);
        }
    }

    /// The pending batch was dispatched as `Change::Retire`. Returns its
    /// cause.
    pub fn dispatched_retire(&mut self) -> Option<Cause> {
        debug_assert!(self.running.is_none(), "one nftables change at a time");
        let batch = self.pending.take()?;
        self.begun += 1;
        self.running = Some(Running {
            cause: batch.cause,
            batch: Some(batch),
        });
        Some(batch.cause)
    }

    /// A whole-table replacement carrying the offload objects was
    /// dispatched (FR-OFL-2): a retirement covering the events pending now;
    /// with none pending, of cause `otherwise`.
    pub fn dispatched_replace(&mut self, otherwise: Cause) -> Cause {
        debug_assert!(self.running.is_none(), "one nftables change at a time");
        let batch = self.pending.take();
        let cause = batch.map_or(otherwise, |b| b.cause);
        self.begun += 1;
        self.running = Some(Running { cause, batch });
        cause
    }

    /// The pending events need no retirement: a replacement without the
    /// offload objects was dispatched (nothing is accelerated once it
    /// commits), or no objects are installed (the next replacement carrying
    /// them retires).
    pub fn clear_pending(&mut self) {
        self.pending = None;
    }

    /// The retirement or replacement in flight completed at `now`
    /// (`wall`): counted by its cause; a failure puts its batch back,
    /// merged with any batch formed meanwhile and due at once, so that the
    /// next application (a retry or the table's repair) covers it. Returns
    /// the cause of what completed.
    pub fn completed(&mut self, ok: bool, now: Instant, wall: std::time::SystemTime) -> Option<Cause> {
        let running = self.running.take()?;
        self.counts.last = Some((running.cause, wall, ok));
        if ok {
            *self.counts.by_cause.entry(running.cause).or_default() += 1;
            self.counts.last_success = Some(wall);
            self.last_success = Some(now);
        } else if let Some(mut b) = running.batch {
            if let Some(later) = self.pending {
                b.first = b.first.min(later.first);
            }
            self.pending = Some(b);
        }
        // A batch formed during the retirement begins at once.
        if let Some(p) = self.pending.as_mut() {
            p.immediate = true;
        }
        Some(running.cause)
    }

    /// The completed retirements.
    pub fn counts(&self) -> &Counts {
        &self.counts
    }

    /// The monotonic time of the last successful retirement.
    pub fn last_success(&self) -> Option<Instant> {
        self.last_success
    }

    /// Retirements begun (the storm window's input, D11).
    pub fn begun(&self) -> u64 {
        self.begun
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// FR-OFL-5: the batch begins 20 ms after its first event, never moved
    /// by later events; its cause is the first event's.
    #[test]
    fn a_batch_begins_20_ms_after_its_first_event() {
        let t = Instant::now();
        let mut r = Retirements::default();
        assert_eq!(r.deadline(), None);
        r.event(Cause::Link, t, true);
        r.event(Cause::Ruleset, t + ms(15), true);
        assert_eq!(r.deadline(), Some(t + ms(20)));
        assert!(!r.due(t + ms(19)));
        assert!(r.due(t + ms(20)));
        assert_eq!(r.dispatched_retire(), Some(Cause::Link));
        assert_eq!(r.deadline(), None);
        assert_eq!(
            r.completed(true, t + ms(60), std::time::SystemTime::UNIX_EPOCH),
            Some(Cause::Link)
        );
        assert_eq!(r.counts().by_cause.get(&Cause::Link), Some(&1));
        assert_eq!(
            r.counts().by_cause.get(&Cause::Ruleset),
            None,
            "counted once, by its first event"
        );
        assert_eq!(r.last_success(), Some(t + ms(60)));
        assert_eq!(r.begun(), 1);
    }

    /// FR-OFL-5: events during a running retirement form the next batch,
    /// which begins at the completion without a further delay.
    #[test]
    fn events_during_a_retirement_form_the_next_batch() {
        let t = Instant::now();
        let mut r = Retirements::default();
        r.event(Cause::Routing, t, true);
        r.dispatched_retire();
        r.event(Cause::Neighbour, t + ms(30), true);
        assert_eq!(r.deadline(), None, "the completion wakes the State");
        r.completed(true, t + ms(50), std::time::SystemTime::UNIX_EPOCH);
        assert_eq!(r.deadline(), Some(t + ms(30)), "due at once");
        assert!(r.due(t + ms(50)));
        assert_eq!(r.dispatched_retire(), Some(Cause::Neighbour));
    }

    /// A replacement carrying the objects covers the events pending at its
    /// dispatch (counted by the first one's cause), not later ones; without
    /// pending events it counts with the cause the State gives.
    #[test]
    fn a_replacement_covers_only_the_events_before_its_dispatch() {
        let t = Instant::now();
        let mut r = Retirements::default();
        assert_eq!(r.dispatched_replace(Cause::Startup), Cause::Startup);
        r.event(Cause::ForeignRouting, t + ms(1), true);
        r.completed(true, t + ms(40), std::time::SystemTime::UNIX_EPOCH);
        assert_eq!(r.counts().by_cause.get(&Cause::Startup), Some(&1));
        assert!(
            r.due(t + ms(40)),
            "an event during the replacement is a batch of its own"
        );
        assert_eq!(r.dispatched_replace(Cause::Config), Cause::ForeignRouting);
        assert_eq!(r.deadline(), None);
    }

    /// A failed retirement puts its batch back, due at once with any batch
    /// formed meanwhile (the earliest first event kept).
    #[test]
    fn a_failure_puts_the_batch_back() {
        let t = Instant::now();
        let mut r = Retirements::default();
        r.event(Cause::Link, t, true);
        r.dispatched_retire();
        r.event(Cause::Ruleset, t + ms(25), true);
        r.completed(false, t + ms(30), std::time::SystemTime::UNIX_EPOCH);
        assert!(r.counts().by_cause.is_empty());
        assert_eq!(r.deadline(), Some(t));
        assert_eq!(r.dispatched_retire(), Some(Cause::Link));
        assert_eq!(r.begun(), 2);
    }

    /// Without installed objects events are not retirements; a removal
    /// discharges the pending ones.
    #[test]
    fn without_objects_nothing_is_scheduled() {
        let t = Instant::now();
        let mut r = Retirements::default();
        r.event(Cause::Link, t, false);
        assert_eq!(r.deadline(), None);
        r.event(Cause::Link, t, true);
        r.clear_pending();
        assert_eq!(r.deadline(), None);
    }

    /// FR-OFL-10: 6 hours after the last successful retirement; a failed
    /// attempt does not restart that time.
    #[test]
    fn the_periodic_retirement_follows_the_last_success() {
        let t = Instant::now();
        let mut r = Retirements::default();
        assert_eq!(r.next_periodic(), None);
        r.dispatched_replace(Cause::Startup);
        r.completed(true, t, std::time::SystemTime::UNIX_EPOCH);
        assert_eq!(r.next_periodic(), Some(t + PERIODIC));
        r.periodic(t + PERIODIC - ms(1));
        assert_eq!(r.deadline(), None);
        r.periodic(t + PERIODIC);
        assert_eq!(r.dispatched_retire(), Some(Cause::Periodic));
        r.completed(false, t + PERIODIC + ms(40), std::time::SystemTime::UNIX_EPOCH);
        assert_eq!(r.last_success(), Some(t), "a failure does not restart it");
    }
}
