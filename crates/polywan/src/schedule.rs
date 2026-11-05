//! Probe scheduling (SPEC.md FR-PROBE-4, design note 12 D5, PK12-D7): the
//! State owns one [`Schedule`] per probed path and commands its prober one
//! round at a time; the prober only runs rounds and reports their actual
//! start. Pure: every time is passed in.
//!
//! Rounds start at a fixed rate from the start of the previous round, given
//! by the cadence; a change of cadence applies from the next round start and
//! never postpones a round already due earlier; immediate rounds start at
//! once, or at the end of the round already running, and coalesce while
//! pending.

use std::time::{Duration, Instant};

/// A ready path's role (SPEC.md §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    InUse,
    Standby,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::InUse => "in_use",
            Role::Standby => "standby",
        }
    }
}

/// A path's cadence (FR-PROBE-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cadence {
    Normal,
    Standby,
    Fast,
}

impl Cadence {
    pub const ALL: [Cadence; 3] = [Cadence::Normal, Cadence::Fast, Cadence::Standby];

    pub fn as_str(self) -> &'static str {
        match self {
            Cadence::Normal => "normal",
            Cadence::Standby => "standby",
            Cadence::Fast => "fast",
        }
    }

    /// The fast cadence takes precedence over the others and over
    /// suspicion; a standby path is probed at the normal cadence while a
    /// path in use of its family is suspected.
    pub fn of(fast: bool, role: Role, suspected: bool) -> Cadence {
        match (fast, role, suspected) {
            (true, _, _) => Cadence::Fast,
            (false, Role::InUse, _) | (false, Role::Standby, true) => Cadence::Normal,
            (false, Role::Standby, false) => Cadence::Standby,
        }
    }
}

/// How a round was started, as `polywan_probe_rounds_total` counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Start {
    Normal,
    Standby,
    Fast,
    /// Started by one of FR-PROBE-4's triggers.
    Immediate,
}

impl Start {
    pub const ALL: [Start; 4] = [Start::Normal, Start::Standby, Start::Fast, Start::Immediate];

    pub fn as_str(self) -> &'static str {
        match self {
            Start::Normal => "normal",
            Start::Standby => "standby",
            Start::Fast => "fast",
            Start::Immediate => "immediate",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// The periods of a path's cadences: `interval`, `standby_interval`, and
/// `F = max(timeout × attempts, 1 s)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Periods {
    pub interval: Duration,
    pub standby: Duration,
    pub fast: Duration,
}

impl Periods {
    pub fn new(interval: Duration, standby: Duration, timeout: Duration, attempts: u8) -> Periods {
        Periods {
            interval,
            standby,
            fast: (timeout * u32::from(attempts)).max(Duration::from_secs(1)),
        }
    }

    fn of(&self, c: Cadence) -> Duration {
        match c {
            Cadence::Normal => self.interval,
            Cadence::Standby => self.standby,
            Cadence::Fast => self.fast,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    periods: Periods,
    cadence: Cadence,
    /// The start of the last round: the prober's measurement once its report
    /// arrived, the dispatch time until then.
    last_start: Option<Instant>,
    /// When the next round is due under the cadence; `None` before the
    /// first round, which is due at once.
    next: Option<Instant>,
    /// The round in flight, by its number.
    running: Option<u64>,
    /// An immediate round is pending (triggers coalesce into it).
    immediate: bool,
    /// The last round ended: the next deadline follows the cadence set
    /// after its result, not the earliest of the old and the new.
    rebase: bool,
    next_round: u64,
}

impl Schedule {
    pub fn new(periods: Periods, cadence: Cadence) -> Schedule {
        Schedule {
            periods,
            cadence,
            last_start: None,
            next: None,
            running: None,
            immediate: false,
            rebase: false,
            next_round: 1,
        }
    }

    pub fn cadence(&self) -> Cadence {
        self.cadence
    }

    pub fn running(&self) -> Option<u64> {
        self.running
    }

    /// A reload's new settings: the cadence's period changes like a change
    /// of cadence, never postponing a round already due.
    pub fn set_periods(&mut self, periods: Periods) {
        if periods != self.periods {
            self.periods = periods;
            self.retarget();
        }
    }

    /// The cadence the path's role, family and last result give. After a
    /// round's end the next round follows it from that round's start;
    /// otherwise a change never postpones a round already due earlier.
    pub fn set_cadence(&mut self, cadence: Cadence) {
        let changed = cadence != self.cadence;
        self.cadence = cadence;
        if std::mem::take(&mut self.rebase) {
            self.next = self.last_start.map(|s| s + self.periods.of(cadence));
        } else if changed {
            self.retarget();
        }
    }

    fn retarget(&mut self) {
        if let Some(s) = self.last_start {
            let new = s + self.periods.of(self.cadence);
            self.next = Some(self.next.map_or(new, |n| n.min(new)));
        }
    }

    /// One of FR-PROBE-4's triggers: an immediate round, coalesced with one
    /// already pending, after the round running if any.
    pub fn immediate(&mut self) {
        self.immediate = true;
    }

    pub fn immediate_pending(&self) -> bool {
        self.immediate
    }

    /// When the next round is due; `None` while a round runs (an immediate
    /// round then waits for its end).
    pub fn due(&self, now: Instant) -> Option<Instant> {
        if self.running.is_some() {
            return None;
        }
        if self.immediate {
            return Some(now);
        }
        Some(self.next.unwrap_or(now))
    }

    /// The number the next started round will have.
    pub fn next_round(&self) -> u64 {
        self.next_round
    }

    /// The State commanded the round [`Schedule::next_round`] at `now`.
    pub fn started(&mut self, now: Instant) -> Start {
        let kind = if std::mem::take(&mut self.immediate) {
            Start::Immediate
        } else {
            match self.cadence {
                Cadence::Normal => Start::Normal,
                Cadence::Standby => Start::Standby,
                Cadence::Fast => Start::Fast,
            }
        };
        self.running = Some(self.next_round);
        self.next_round += 1;
        self.last_start = Some(now);
        self.next = Some(now + self.periods.of(self.cadence));
        kind
    }

    /// A round's report: whether it is the round in flight. Its actual start
    /// replaces the dispatch time; the cadence set next places the round
    /// after it.
    pub fn ended(&mut self, round: u64, start: Instant) -> bool {
        if self.running != Some(round) {
            return false;
        }
        self.running = None;
        self.last_start = Some(start);
        self.next = Some(start + self.periods.of(self.cadence));
        self.rebase = true;
        true
    }

    /// The round in flight is lost without a report (its command could not
    /// be delivered, or its prober was replaced): nothing runs, and the
    /// round's place stays as dispatched.
    pub fn lost(&mut self) {
        self.running = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn periods() -> Periods {
        Periods::new(5 * S, 60 * S, S, 2)
    }

    /// Runs the round due at `at` and ends it `took` later, the cadence set
    /// afterwards to `then`.
    fn round(s: &mut Schedule, at: Instant, took: Duration, then: Cadence) -> Start {
        assert!(s.due(at).is_some_and(|d| d <= at), "due by {at:?}");
        let id = s.next_round();
        let kind = s.started(at);
        assert_eq!(s.due(at + took), None, "rounds never overlap");
        assert!(s.ended(id, at));
        s.set_cadence(then);
        kind
    }

    #[test]
    fn fast_is_max_of_a_round_and_one_second() {
        assert_eq!(periods().fast, 2 * S);
        assert_eq!(Periods::new(5 * S, 5 * S, Duration::from_millis(300), 2).fast, S);
    }

    #[test]
    fn the_cadence_of_role_suspicion_and_failure() {
        assert_eq!(Cadence::of(false, Role::InUse, false), Cadence::Normal);
        assert_eq!(Cadence::of(false, Role::Standby, false), Cadence::Standby);
        assert_eq!(Cadence::of(false, Role::Standby, true), Cadence::Normal);
        assert_eq!(Cadence::of(true, Role::Standby, false), Cadence::Fast);
        assert_eq!(Cadence::of(true, Role::Standby, true), Cadence::Fast);
    }

    #[test]
    fn rounds_start_at_a_fixed_rate_from_the_previous_start() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Standby);
        assert_eq!(s.due(t0), Some(t0), "the first round at once");
        assert_eq!(round(&mut s, t0, S, Cadence::Standby), Start::Standby);
        assert_eq!(s.due(t0 + S), Some(t0 + 60 * S));
        round(&mut s, t0 + 60 * S, S, Cadence::Standby);
        assert_eq!(s.due(t0 + 61 * S), Some(t0 + 120 * S));
    }

    /// A move to a shorter cadence applies at once from the last start; a
    /// move to a longer one never postpones the round already due.
    #[test]
    fn a_change_of_cadence_never_postpones_a_round_already_due() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Standby);
        round(&mut s, t0, S, Cadence::Standby);
        s.set_cadence(Cadence::Normal);
        assert_eq!(s.due(t0 + 2 * S), Some(t0 + 5 * S));
        s.set_cadence(Cadence::Standby);
        assert_eq!(s.due(t0 + 2 * S), Some(t0 + 5 * S), "not postponed");
        round(&mut s, t0 + 5 * S, S, Cadence::Standby);
        assert_eq!(s.due(t0 + 6 * S), Some(t0 + 65 * S), "then the new cadence");
    }

    /// After a failed round of an `up` path, the next starts F after it; a
    /// pass returns to the role's cadence from that round's start.
    #[test]
    fn fast_rounds_follow_a_failed_round_and_end_on_a_pass() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Normal);
        round(&mut s, t0, S, Cadence::Fast);
        assert_eq!(s.due(t0 + S), Some(t0 + 2 * S));
        assert_eq!(round(&mut s, t0 + 2 * S, S, Cadence::Normal), Start::Fast);
        assert_eq!(
            s.due(t0 + 3 * S),
            Some(t0 + 7 * S),
            "normal from the passing round's start"
        );
    }

    /// An immediate round starts at once; during a round, at its end; the
    /// triggers meanwhile coalesce; the next round then follows the cadence
    /// from the immediate round's start.
    #[test]
    fn immediate_rounds_start_at_once_or_after_the_running_round_and_coalesce() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Standby);
        round(&mut s, t0, S, Cadence::Standby);
        s.immediate();
        s.immediate();
        assert_eq!(s.due(t0 + 10 * S), Some(t0 + 10 * S));
        assert_eq!(round(&mut s, t0 + 10 * S, S, Cadence::Normal), Start::Immediate);
        assert!(!s.immediate_pending(), "coalesced into one");
        assert_eq!(s.due(t0 + 11 * S), Some(t0 + 15 * S));
        // During a round.
        let id = s.next_round();
        assert_eq!(s.started(t0 + 15 * S), Start::Normal);
        s.immediate();
        assert_eq!(s.due(t0 + 15 * S), None);
        s.ended(id, t0 + 15 * S);
        s.set_cadence(Cadence::Normal);
        assert_eq!(s.due(t0 + 16 * S), Some(t0 + 16 * S), "at the end of the running round");
        assert_eq!(s.started(t0 + 16 * S), Start::Immediate);
    }

    #[test]
    fn a_stale_report_is_not_the_round_in_flight() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Normal);
        let id = s.next_round();
        s.started(t0);
        assert!(!s.ended(id + 1, t0));
        assert_eq!(s.running(), Some(id));
        s.lost();
        assert_eq!(s.due(t0), Some(t0 + 5 * S), "the lost round keeps its place");
        assert!(!s.ended(id, t0), "and its late report is not taken");
    }

    /// The prober's measured start replaces the dispatch time.
    #[test]
    fn the_measured_start_places_the_next_round() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Normal);
        let id = s.next_round();
        s.started(t0);
        s.ended(id, t0 + Duration::from_millis(20));
        s.set_cadence(Cadence::Normal);
        assert_eq!(s.due(t0 + S), Some(t0 + Duration::from_millis(5020)));
    }

    #[test]
    fn new_periods_never_postpone() {
        let t0 = Instant::now();
        let mut s = Schedule::new(periods(), Cadence::Normal);
        round(&mut s, t0, S, Cadence::Normal);
        s.set_periods(Periods::new(10 * S, 60 * S, S, 2));
        assert_eq!(s.due(t0 + S), Some(t0 + 5 * S));
        s.set_periods(Periods::new(3 * S, 60 * S, S, 2));
        assert_eq!(s.due(t0 + S), Some(t0 + 3 * S));
    }
}
