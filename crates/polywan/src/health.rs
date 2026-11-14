//! Health state machine of a path (SPEC.md §5.3).

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    Down,
    Up,
}

/// Reason of a transition (FR-HEALTH-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    ProbeFailed,
    Degraded,
    CarrierLost,
    InterfaceRemoved,
    IdentityConflict,
    AddressLost,
    AddressConflict,
    GatewayLost,
    RouteInstallFailed,
    ProbesRecovered,
    /// The roaming hold's return (FR-HEALTH-3).
    CarrierRestored,
    Startup,
}

impl Reason {
    /// FR-HEALTH-4's word, as the registry writes it.
    pub fn as_str(self) -> &'static str {
        crate::doc::TransitionReason::from(self).as_str()
    }

    /// The readiness reason it is, if it is one (FR-HEALTH-4).
    pub fn readiness(self) -> Option<crate::doc::ReadinessReason> {
        use crate::doc::ReadinessReason as R;
        Some(match self {
            Reason::CarrierLost => R::CarrierLost,
            Reason::InterfaceRemoved => R::InterfaceRemoved,
            Reason::IdentityConflict => R::IdentityConflict,
            Reason::AddressLost => R::AddressLost,
            Reason::AddressConflict => R::AddressConflict,
            Reason::GatewayLost => R::GatewayLost,
            Reason::RouteInstallFailed => R::RouteInstallFailed,
            Reason::ProbeFailed
            | Reason::Degraded
            | Reason::ProbesRecovered
            | Reason::CarrierRestored
            | Reason::Startup => return None,
        })
    }
}

impl From<State> for crate::doc::HealthState {
    fn from(s: State) -> crate::doc::HealthState {
        match s {
            State::Up => crate::doc::HealthState::Up,
            State::Down => crate::doc::HealthState::Down,
        }
    }
}

impl From<Reason> for crate::doc::TransitionReason {
    fn from(r: Reason) -> crate::doc::TransitionReason {
        use crate::doc::TransitionReason as T;
        match r {
            Reason::ProbeFailed => T::ProbeFailed,
            Reason::Degraded => T::QualityDegraded,
            Reason::CarrierLost => T::CarrierLost,
            Reason::InterfaceRemoved => T::InterfaceRemoved,
            Reason::IdentityConflict => T::IdentityConflict,
            Reason::AddressLost => T::AddressLost,
            Reason::AddressConflict => T::AddressConflict,
            Reason::GatewayLost => T::GatewayLost,
            Reason::RouteInstallFailed => T::RouteInstallFailed,
            Reason::ProbesRecovered => T::ProbesRecovered,
            Reason::CarrierRestored => T::CarrierRestored,
            Reason::Startup => T::Startup,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a completed probe round (FR-PROBE-4, FR-PROBE-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Round {
    Passed,
    Failed,
    /// Passed reachability but violated a quality gate.
    Degraded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub from: State,
    pub to: State,
    pub reason: Reason,
}

/// Hysteresis settings (FR-HEALTH-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hysteresis {
    pub fall: u8,
    pub rise: u8,
}

/// Checkpointed part of the machine (IMPL-5 health checkpoint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub state: State,
    pub passes: u8,
    pub failures: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    state: State,
    reason: Reason,
    passes: u8,
    failures: u8,
    /// The next completed round sets the state directly: the first round of
    /// a cold start, or the deciding round after the roaming hold's return
    /// (FR-HEALTH-3), a failure taking the path `down` at once.
    first_round_decides: bool,
    ready: bool,
    /// UDP recovery's cause (FR-UDP-1, design note 10 O1): since the path
    /// went `down`, a reachability check failed or readiness was lost; a
    /// quality gate alone never sets it, later passed rounds keep it, and
    /// only `up` ends it.
    failing: bool,
}

impl Machine {
    /// FR-HEALTH-1. `ready` is applied first: a path that is not ready starts
    /// `down`. `warm` is a checkpoint from the same boot taken less than 10
    /// minutes earlier, already matched to this path's identity.
    pub fn new(ready: bool, not_ready_reason: Reason, warm: Option<Snapshot>) -> Machine {
        match (ready, warm) {
            (false, _) => Machine {
                state: State::Down,
                reason: not_ready_reason,
                passes: 0,
                failures: 0,
                first_round_decides: false,
                ready: false,
                // A path not yet discovered is no failure.
                failing: not_ready_reason != Reason::Startup,
            },
            (true, Some(s)) => Machine {
                state: s.state,
                reason: Reason::Startup,
                passes: s.passes,
                failures: s.failures,
                first_round_decides: false,
                ready: true,
                // A checkpoint does not record the cause: the next failed
                // check while `down` gives it.
                failing: false,
            },
            (true, None) => Machine {
                state: State::Up,
                reason: Reason::Startup,
                passes: 0,
                failures: 0,
                first_round_decides: true,
                ready: true,
                failing: false,
            },
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn reason(&self) -> Reason {
        self.reason
    }

    pub fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn is_up(&self) -> bool {
        self.state == State::Up
    }

    /// Consecutive failed rounds towards `fall` (FR-HEALTH-2): a path in use
    /// that is `up` with a non-zero count is suspected (FR-PROBE-4).
    pub fn failures(&self) -> u8 {
        self.failures
    }

    /// Consecutive passed rounds towards `rise`.
    pub fn passes(&self) -> u8 {
        self.passes
    }

    /// Whether UDP recovery's cause holds (FR-UDP-1).
    pub fn failing(&self) -> bool {
        self.failing
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            state: self.state,
            passes: self.passes,
            failures: self.failures,
        }
    }

    fn go(&mut self, to: State, reason: Reason) -> Option<Transition> {
        self.reason = reason;
        if self.state == to {
            return None;
        }
        let from = self.state;
        self.state = to;
        self.failing = to == State::Down && reason != Reason::Degraded;
        Some(Transition { from, to, reason })
    }

    /// Readiness change (FR-HEALTH-3): losing readiness is immediate; a path
    /// that becomes ready again starts `down` and needs `rise` passed rounds.
    /// A path that stays not ready takes the current cause as its reason,
    /// with no transition (FR-API-6, owner's decision 33).
    pub fn set_ready(&mut self, ready: bool, reason: Reason) -> Option<Transition> {
        if ready == self.ready {
            if !ready {
                self.reason = reason;
            }
            return None;
        }
        self.ready = ready;
        self.passes = 0;
        self.failures = 0;
        self.first_round_decides = false;
        if ready {
            return None;
        }
        let t = self.go(State::Down, reason);
        self.failing = true;
        t
    }

    /// The roaming hold's return (FR-HEALTH-3): a path that is not ready
    /// becomes ready and `up` at once with `carrier_restored`, its next
    /// completed round deciding. A path already ready is unchanged.
    pub fn restore(&mut self) -> Option<Transition> {
        if self.ready {
            return None;
        }
        let _ = self.set_ready(true, Reason::CarrierRestored);
        self.first_round_decides = true;
        self.go(State::Up, Reason::CarrierRestored)
    }

    /// A completed round (FR-HEALTH-2). Rounds of a path that is not ready
    /// are ignored; the prober is stopped in that case anyway.
    pub fn round(&mut self, round: Round, h: Hysteresis) -> Option<Transition> {
        if !self.ready {
            return None;
        }
        let failure_reason = |r| {
            if r == Round::Degraded {
                Reason::Degraded
            } else {
                Reason::ProbeFailed
            }
        };
        if self.first_round_decides {
            self.first_round_decides = false;
            return match round {
                Round::Passed => {
                    self.passes = 1;
                    None
                }
                r => {
                    self.failures = 1;
                    self.go(State::Down, failure_reason(r))
                }
            };
        }
        match round {
            Round::Passed => {
                self.failures = 0;
                self.passes = self.passes.saturating_add(1);
                if self.state == State::Down && self.passes >= h.rise {
                    return self.go(State::Up, Reason::ProbesRecovered);
                }
            }
            r => {
                self.passes = 0;
                self.failures = self.failures.saturating_add(1);
                if self.state == State::Down && r == Round::Failed {
                    self.failing = true;
                }
                if self.state == State::Up && self.failures >= h.fall {
                    return self.go(State::Down, failure_reason(r));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: Hysteresis = Hysteresis { fall: 2, rise: 3 };

    /// Owner's decision 33 (FR-API-6): a path that stays not ready shows
    /// the current cause, with no transition; a ready path keeps the reason
    /// of its last transition.
    #[test]
    fn a_path_that_stays_not_ready_follows_its_cause() {
        let mut m = Machine::new(true, Reason::Startup, None);
        let t = m.set_ready(false, Reason::CarrierLost).unwrap();
        assert_eq!((t.to, t.reason), (State::Down, Reason::CarrierLost));
        assert_eq!(m.set_ready(false, Reason::InterfaceRemoved), None);
        assert_eq!(m.reason(), Reason::InterfaceRemoved);
        assert_eq!(m.set_ready(false, Reason::IdentityConflict), None);
        assert_eq!(m.reason(), Reason::IdentityConflict);
        assert_eq!(m.set_ready(true, Reason::Startup), None);
        assert_eq!(m.reason(), Reason::IdentityConflict, "until its next transition");
        assert_eq!(m.set_ready(true, Reason::InterfaceRemoved), None);
        assert_eq!(m.reason(), Reason::IdentityConflict, "a ready path keeps it");
    }

    #[test]
    fn cold_start_is_optimistic_and_the_first_round_decides() {
        let mut m = Machine::new(true, Reason::Startup, None);
        assert!(m.is_up());
        let t = m.round(Round::Failed, H).unwrap();
        assert_eq!((t.to, t.reason), (State::Down, Reason::ProbeFailed));
        let mut m = Machine::new(true, Reason::Startup, None);
        assert_eq!(m.round(Round::Passed, H), None);
        // After the first round, normal hysteresis.
        assert_eq!(m.round(Round::Failed, H), None);
        assert_eq!(m.round(Round::Failed, H).map(|t| t.to), Some(State::Down));
    }

    #[test]
    fn not_ready_starts_down_with_its_reason() {
        let m = Machine::new(false, Reason::CarrierLost, None);
        assert_eq!((m.state(), m.reason()), (State::Down, Reason::CarrierLost));
    }

    #[test]
    fn warm_start_resumes_the_checkpoint() {
        let snap = Snapshot {
            state: State::Down,
            passes: 2,
            failures: 0,
        };
        let mut m = Machine::new(true, Reason::Startup, Some(snap));
        assert!(!m.is_up());
        let t = m.round(Round::Passed, H).unwrap();
        assert_eq!((t.to, t.reason), (State::Up, Reason::ProbesRecovered));
    }

    #[test]
    fn hysteresis_needs_fall_and_rise_consecutive_rounds() {
        let mut m = Machine::new(
            true,
            Reason::Startup,
            Some(Snapshot {
                state: State::Up,
                passes: 0,
                failures: 0,
            }),
        );
        assert_eq!(m.round(Round::Failed, H), None);
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(m.round(Round::Failed, H), None);
        let t = m.round(Round::Degraded, H).unwrap();
        assert_eq!(t.reason, Reason::Degraded);
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(m.round(Round::Failed, H), None);
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(m.round(Round::Passed, H).map(|t| t.to), Some(State::Up));
    }

    /// FR-UDP-1 (design note 10 O1): a quality gate alone is no cause; a
    /// failed check or a readiness loss while `down` is, and stays until
    /// `up`, whatever the later rounds give.
    #[test]
    fn recovery_cause_follows_reachability_and_readiness() {
        let up = Snapshot {
            state: State::Up,
            passes: 0,
            failures: 0,
        };
        let mut m = Machine::new(true, Reason::Startup, Some(up));
        m.round(Round::Degraded, H);
        assert_eq!(m.round(Round::Degraded, H).map(|t| t.reason), Some(Reason::Degraded));
        assert!(!m.failing(), "down for quality only");
        m.round(Round::Passed, H);
        assert!(!m.failing());
        m.round(Round::Failed, H);
        assert!(m.failing(), "then a failed check");
        m.round(Round::Passed, H);
        m.round(Round::Degraded, H);
        assert!(m.failing(), "kept while down");
        for _ in 0..3 {
            m.round(Round::Passed, H);
        }
        assert!(m.is_up() && !m.failing(), "up ends it");
        m.round(Round::Failed, H);
        m.round(Round::Failed, H);
        assert!(m.failing(), "down for a failed check");
        let mut q = Machine::new(true, Reason::Startup, Some(up));
        q.round(Round::Degraded, H);
        q.round(Round::Degraded, H);
        q.set_ready(false, Reason::CarrierLost);
        assert!(q.failing(), "down for quality, then a readiness loss");
        assert!(Machine::new(false, Reason::CarrierLost, None).failing());
        assert!(!Machine::new(false, Reason::Startup, None).failing());
        let down = Snapshot {
            state: State::Down,
            ..up
        };
        assert!(!Machine::new(true, Reason::Startup, Some(down)).failing());
    }

    #[test]
    fn readiness_loss_is_immediate_and_recovery_needs_rise() {
        let mut m = Machine::new(true, Reason::Startup, None);
        let t = m.set_ready(false, Reason::CarrierLost).unwrap();
        assert_eq!((t.from, t.to, t.reason), (State::Up, State::Down, Reason::CarrierLost));
        assert_eq!(
            m.round(Round::Passed, H),
            None,
            "rounds of a path that is not ready are ignored"
        );
        assert_eq!(m.set_ready(true, Reason::Startup), None);
        assert!(!m.is_up(), "startup optimism applies only to cold start");
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(m.round(Round::Passed, H), None);
        assert_eq!(
            m.round(Round::Passed, H).map(|t| t.reason),
            Some(Reason::ProbesRecovered)
        );
    }

    /// FR-HEALTH-3's roaming hold: `up` at once with `carrier_restored`,
    /// the next completed round deciding without `fall`.
    #[test]
    fn the_roaming_hold_restores_up_and_its_round_decides() {
        for (round, down) in [
            (Round::Passed, None),
            (Round::Failed, Some(Reason::ProbeFailed)),
            (Round::Degraded, Some(Reason::Degraded)),
        ] {
            let mut m = Machine::new(true, Reason::Startup, None);
            m.round(Round::Passed, H);
            m.set_ready(false, Reason::CarrierLost);
            let t = m.restore().unwrap();
            assert_eq!(
                (t.from, t.to, t.reason),
                (State::Down, State::Up, Reason::CarrierRestored)
            );
            assert!(m.first_round_decides && m.is_ready() && !m.failing());
            let t = m.round(round, H);
            assert_eq!(t.map(|t| t.reason), down, "{round:?}");
            assert!(!m.first_round_decides);
            // Then the ordinary hysteresis.
            if down.is_none() {
                assert_eq!(m.round(Round::Failed, H), None, "fall applies again");
            }
        }
        // A readiness loss before the deciding round ends it.
        let mut m = Machine::new(true, Reason::Startup, None);
        m.set_ready(false, Reason::CarrierLost);
        m.restore();
        m.set_ready(false, Reason::CarrierLost);
        assert!(!m.first_round_decides);
        assert_eq!(m.restore().map(|t| t.reason), Some(Reason::CarrierRestored));
        assert_eq!(m.restore(), None, "already ready");
    }
}
