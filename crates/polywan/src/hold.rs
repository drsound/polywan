//! The roaming hold (SPEC.md FR-HEALTH-3; design note 12 D7 with PK12-D10,
//! D17): a path that was `up` and loses readiness to a loss of carrier
//! alone, and is ready again within [`HOLD_MS`] on the same incarnation
//! with its local addresses and its gateway kept throughout on the same
//! basis, returns to `up` at once with `carrier_restored`; its next round
//! decides.
//!
//! Continuity is checked against the view after every routing
//! notification and every read that replaces part of it, so that a value
//! removed and added again breaks the hold although the end state looks
//! the same; [`Hold::continues`] is that check, over discovery's result
//! with retention applied.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::discover::{Discovered, Support};
use crate::health::Reason;
use crate::plan::ReadyPath;

/// How long the carrier may stay lost (FR-HEALTH-3), on `CLOCK_BOOTTIME`
/// so that a suspend never looks short. A fixed value, not a key.
pub const HOLD_MS: u64 = 5_000;

/// How long a path that has returned through the hold in the daemon's
/// current run must have been `up` without interruption before a loss of
/// carrier is held again (FR-HEALTH-3, owner's decision 30): a link that
/// drops its carrier over and over is held once, then needs the ordinary
/// `rise`; so does one that went `down` for another reason and came back
/// less than a minute before the loss. On `CLOCK_BOOTTIME`, a fixed value.
pub const REPEAT_MS: u64 = 60_000;

/// Whether a loss of carrier at `boottime_ms` comes too soon to be held:
/// the path has returned through the hold in this run (`returned`) and has
/// been `up` since `up_since_ms` for less than [`REPEAT_MS`] (shorter
/// under the test hook of AS-81).
pub fn too_soon(returned: bool, up_since_ms: u64, boottime_ms: u64) -> bool {
    returned && boottime_ms.saturating_sub(up_since_ms) < crate::test_hooks::hold_repeat_ms(REPEAT_MS)
}

/// A path's roaming hold, from its loss of carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    /// The loss, on `CLOCK_BOOTTIME`.
    since_ms: u64,
    /// The path's values when it was ready: device, gateway, `onlink`,
    /// source.
    path: ReadyPath,
    /// Its gateway was a retained one (FR-DISC-3): the basis it must keep.
    retained: bool,
    /// The route its gateway rests on, which must not go (Codex
    /// PK12B-C11): another route giving the same gateway is no continuity.
    support: Option<Support>,
    /// Its local addresses, none of which may go.
    local: BTreeSet<IpAddr>,
}

impl Hold {
    /// A path `up` and ready, discovered as `was`, that discovery now finds
    /// `now`: a hold when the carrier loss alone withdraws its readiness,
    /// with the values it had.
    pub fn start(was: &Discovered, now: &Discovered, boottime_ms: u64) -> Option<Hold> {
        let hold = Hold {
            since_ms: boottime_ms,
            path: *was.ready.as_ref().ok()?,
            retained: was.retained.is_some(),
            support: was.support,
            local: was.local_addresses.clone(),
        };
        (now.ready == Err(Reason::CarrierLost) && hold.continues(now)).then_some(hold)
    }

    /// The path keeps the hold's values on the same basis and route, with
    /// the carrier lost alone or ready again, and none of its local
    /// addresses gone.
    pub fn continues(&self, d: &Discovered) -> bool {
        let values = match &d.ready {
            Ok(r) => Some(r),
            Err(Reason::CarrierLost) if d.carrier_alone => d.carrier_only.as_ref(),
            Err(_) => None,
        };
        values == Some(&self.path)
            && d.retained.is_some() == self.retained
            && d.support == self.support
            && d.local_addresses.is_superset(&self.local)
    }

    /// The path's values it keeps.
    pub fn path(&self) -> &ReadyPath {
        &self.path
    }

    /// The route its gateway rests on.
    pub fn support(&self) -> Option<Support> {
        self.support
    }

    /// The view breaks the hold only by the absence of its gateway's
    /// route: the same device, basis and addresses, no other failure. An
    /// expiry of that route the view shows but its re-read has not
    /// confirmed waits for the re-read (PK12-D17, Codex PK12B-C17); any
    /// other failure ends the hold at once.
    pub fn waits_for_route(&self, d: &Discovered) -> bool {
        let route_only = match d.ready {
            Err(Reason::CarrierLost) => d.carrier_alone && d.carrier_only.is_none(),
            Err(Reason::GatewayLost) => true,
            _ => false,
        };
        route_only
            && d.ifindex == Some(self.path.ifindex)
            && d.source.map(|s| s.address) == Some(self.path.source)
            && d.retained.is_some() == self.retained
            && d.local_addresses.is_superset(&self.local)
    }

    /// Whether the hold's time has passed at `boottime_ms`.
    pub fn expired(&self, boottime_ms: u64) -> bool {
        boottime_ms.saturating_sub(self.since_ms) > HOLD_MS
    }

    /// At an evaluation: `raw` is discovery's result with retention,
    /// `ready` the path's readiness once its prerequisites are counted
    /// (route installation, its device's settings, FR-DISC-7).
    pub fn decide(&self, raw: &Discovered, ready: Option<&ReadyPath>, boottime_ms: u64) -> Decision {
        if self.expired(boottime_ms) || !self.continues(raw) {
            return Decision::Ended;
        }
        match (&raw.ready, ready) {
            (Ok(_), Some(r)) if *r == self.path => Decision::Restored,
            (Err(Reason::CarrierLost), _) => Decision::Held,
            // Ready by discovery but a prerequisite fails (a setting's
            // re-application, the route's installation): any other
            // readiness failure ends the hold.
            _ => Decision::Ended,
        }
    }
}

/// What an evaluation makes of a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The carrier is still lost, every condition kept.
    Held,
    /// Ready again in time with every condition kept: `up` at once.
    Restored,
    /// A condition failed or the time passed: the ordinary `rise`.
    Ended,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn a(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    fn path() -> ReadyPath {
        ReadyPath {
            ifindex: 3,
            gateway: Some(a(1)),
            onlink: false,
            source: a(10),
        }
    }

    fn ready() -> Discovered {
        Discovered {
            ifindex: Some(3),
            ready: Ok(path()),
            local_addresses: [a(10), a(11)].into(),
            gateway_missing: false,
            group_only: false,
            automatic: true,
            source: Some(crate::state::Prefix {
                address: a(10),
                len: 24,
            }),
            retained: None,
            route: None,
            carrier_only: None,
            support: Some(Support::Default {
                table: 254,
                metric: 0,
                nexthop: None,
            }),
            carrier_alone: false,
        }
    }

    fn lost() -> Discovered {
        Discovered {
            ready: Err(Reason::CarrierLost),
            carrier_only: Some(path()),
            carrier_alone: true,
            ..ready()
        }
    }

    #[test]
    fn a_carrier_loss_alone_starts_a_hold_and_its_return_restores() {
        let h = Hold::start(&ready(), &lost(), 1_000).expect("a hold");
        assert_eq!(h.decide(&lost(), None, 3_000), Decision::Held);
        assert_eq!(
            h.decide(&ready(), Some(&path()), 6_000),
            Decision::Restored,
            "5 s exactly"
        );
        assert_eq!(h.decide(&ready(), Some(&path()), 6_001), Decision::Ended, "past 5 s");
        assert_eq!(h.decide(&lost(), None, 6_001), Decision::Ended);
        let gone = Discovered {
            ready: Err(Reason::GatewayLost),
            carrier_only: None,
            ..lost()
        };
        assert_eq!(h.decide(&gone, None, 3_000), Decision::Ended, "the gateway lost");
        assert!(h.waits_for_route(&gone), "only the route missing");
        let without_route = Discovered {
            carrier_only: None,
            ..lost()
        };
        assert!(h.waits_for_route(&without_route));
        let fewer = Discovered {
            local_addresses: [a(10)].into(),
            ..without_route.clone()
        };
        assert!(!h.waits_for_route(&fewer), "an address gone as well");
        let other_source = Discovered {
            source: Some(crate::state::Prefix {
                address: a(11),
                len: 24,
            }),
            ..without_route.clone()
        };
        assert!(!h.waits_for_route(&other_source), "another source (Codex PK12B-C21)");
        let set_down = Discovered {
            carrier_alone: false,
            ..without_route
        };
        assert!(!h.waits_for_route(&set_down));
    }

    #[test]
    fn any_other_condition_or_a_changed_value_gives_no_hold() {
        // Another reason, or the carrier loss with something else failing.
        for reason in [Reason::GatewayLost, Reason::AddressLost, Reason::InterfaceRemoved] {
            let d = Discovered {
                ready: Err(reason),
                ..lost()
            };
            assert_eq!(Hold::start(&ready(), &d, 0), None, "{reason:?}");
        }
        let no_gateway = Discovered {
            carrier_only: None,
            ..lost()
        };
        assert_eq!(Hold::start(&ready(), &no_gateway, 0), None);
        let other = Discovered {
            carrier_only: Some(ReadyPath {
                gateway: Some(a(2)),
                ..path()
            }),
            ..lost()
        };
        assert_eq!(Hold::start(&ready(), &other, 0), None, "another gateway");
        let fewer = Discovered {
            local_addresses: [a(10)].into(),
            ..lost()
        };
        assert_eq!(Hold::start(&ready(), &fewer, 0), None, "an address gone");
        let retained = Discovered {
            retained: Some("tun0".into()),
            ..lost()
        };
        assert_eq!(Hold::start(&ready(), &retained, 0), None, "another basis");
        assert_eq!(Hold::start(&lost(), &lost(), 0), None, "not ready before");
        let other_route = Discovered {
            support: Some(Support::Default {
                table: 200,
                metric: 0,
                nexthop: None,
            }),
            ..lost()
        };
        assert_eq!(
            Hold::start(&ready(), &other_route, 0),
            None,
            "another route, same gateway"
        );
        let set_down = Discovered {
            carrier_alone: false,
            ..lost()
        };
        assert_eq!(Hold::start(&ready(), &set_down, 0), None, "the link set down");
    }

    #[test]
    fn a_return_with_a_failing_prerequisite_or_other_values_ends_it() {
        let h = Hold::start(&ready(), &lost(), 0).unwrap();
        assert_eq!(h.decide(&ready(), None, 100), Decision::Ended, "a setting failing");
        let moved = Discovered {
            ready: Ok(ReadyPath { ifindex: 4, ..path() }),
            ..ready()
        };
        assert_eq!(h.decide(&moved, moved.ready.as_ref().ok(), 100), Decision::Ended);
        let onlink = ReadyPath { onlink: true, ..path() };
        let d = Discovered {
            ready: Ok(onlink),
            ..ready()
        };
        assert_eq!(h.decide(&d, Some(&onlink), 100), Decision::Ended);
        // Another address added keeps it.
        let more = Discovered {
            local_addresses: [a(10), a(11), a(12)].into(),
            ..ready()
        };
        assert_eq!(h.decide(&more, Some(&path()), 100), Decision::Restored);
    }

    #[test]
    fn a_retained_gateway_keeps_its_basis() {
        let was = Discovered {
            retained: Some("tun0".into()),
            ..ready()
        };
        let now = Discovered {
            retained: Some("tun0".into()),
            ..lost()
        };
        let h = Hold::start(&was, &now, 0).expect("a hold on a retained gateway");
        assert_eq!(h.decide(&now, None, 10), Decision::Held);
        // The VPN-default candidate gone: retention ends, the value is
        // discovery's own again.
        assert_eq!(h.decide(&lost(), None, 20), Decision::Ended);
        // The discovered default back with the same gateway: another basis.
        assert_eq!(h.decide(&ready(), Some(&path()), 20), Decision::Ended);
    }

    #[test]
    fn an_ipv4_point_to_point_path_needs_no_gateway() {
        let p = ReadyPath {
            gateway: None,
            ..path()
        };
        let was = Discovered {
            ready: Ok(p),
            automatic: false,
            ..ready()
        };
        let now = Discovered {
            ready: Err(Reason::CarrierLost),
            carrier_only: Some(p),
            carrier_alone: true,
            ..was.clone()
        };
        let h = Hold::start(&was, &now, 0).unwrap();
        assert_eq!(h.decide(&was, Some(&p), 4_000), Decision::Restored);
    }

    #[test]
    fn after_a_held_return_a_loss_is_held_only_once_up_a_minute() {
        assert!(!too_soon(false, 10_000, 12_000), "never returned through the hold");
        assert!(too_soon(true, 10_000, 12_000), "a link flapping every 2 s");
        assert!(too_soon(true, 10_000, 69_999));
        assert!(!too_soon(true, 10_000, 70_000), "up a minute exactly");
        // Back `up` by `rise` 40 s after a held return at 10 s (down in
        // between for another reason): the minute counts from 50 s.
        assert!(too_soon(true, 50_000, 80_000), "up 30 s only");
        assert!(!too_soon(true, 50_000, 110_000));
    }
}
