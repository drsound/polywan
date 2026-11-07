//! Event damping (SPEC.md FR-EV-4): `detection_changed` and
//! `offload_changed` follow conditions other software can toggle rapidly.
//! The State passes every event through the [`Damper`] before logging it and
//! before the bus (the API's event ring, email and hooks), so that all of
//! them see the same events.
//!
//! The object of an event is the offload as a whole, or a finding's
//! identity: its code and the object it concerns. Its first change is
//! emitted at once; later changes are accumulated until 10 s have passed
//! since the object's previous event, then emitted as one event whose `old`
//! is the previously reported state, `new` the current one and `changes`
//! the number of changes it summarises, also when the state is back where
//! it was reported. At most one event per object in any 10 s.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use tokio::time::Instant;

use crate::doc::{Code, EventType, Object};
use crate::events::{EventBody, NewEvent};

/// The least time between two events of one object (FR-EV-4).
pub const INTERVAL: Duration = Duration::from_secs(10);

/// An object of FR-EV-4.
type Key = (EventType, Option<Code>, Object);

#[derive(Debug)]
struct Slot {
    /// When its last event was emitted.
    last: Instant,
    /// The state its last event reported.
    reported: Option<Value>,
    /// The latest change held back, and how many changes it summarises.
    held: Option<(NewEvent, u32)>,
}

/// The damper of the State's events.
#[derive(Debug, Default)]
pub struct Damper {
    slots: BTreeMap<Key, Slot>,
}

/// Whether FR-EV-4 damps the type.
fn damped(body: &EventBody) -> bool {
    matches!(
        body,
        EventBody::DetectionChanged { .. } | EventBody::OffloadChanged { .. }
    )
}

/// The `old`, `new` and `changes` of a damped type.
fn states(body: &mut EventBody) -> Option<(&mut Option<Value>, &mut Option<Value>, &mut Option<u32>)> {
    match body {
        EventBody::DetectionChanged { old, new, changes } | EventBody::OffloadChanged { old, new, changes } => {
            Some((old, new, changes))
        }
        _ => None,
    }
}

fn key(e: &NewEvent) -> Key {
    (e.body.event_type(), e.code, e.object.clone())
}

impl Damper {
    /// Admits one event at `now`: what to emit now, in order. An event of
    /// another type passes; a damped one is emitted when its object had no
    /// event in the last 10 s, otherwise held, merged with what was held.
    pub fn admit(&mut self, mut e: NewEvent, now: Instant) -> Option<NewEvent> {
        if !damped(&e.body) {
            return Some(e);
        }
        let k = key(&e);
        match self.slots.get_mut(&k) {
            Some(slot) if slot.held.is_some() || now < slot.last + INTERVAL => {
                let count = slot.held.as_ref().map_or(0, |(_, n)| *n) + 1;
                slot.held = Some((e, count));
                if now >= slot.last + INTERVAL {
                    return slot.release(now);
                }
                None
            }
            _ => {
                if let Some((_, new, changes)) = states(&mut e.body) {
                    // A summary [`Damper::finish`] released keeps its count.
                    changes.get_or_insert(1);
                    let reported = new.clone();
                    self.slots.insert(
                        k,
                        Slot {
                            last: now,
                            reported,
                            held: None,
                        },
                    );
                }
                Some(e)
            }
        }
    }

    /// The held events whose object's 10 s have passed at `now`, each one
    /// event summarising its changes; objects quiet for 10 s are forgotten.
    pub fn due(&mut self, now: Instant) -> Vec<NewEvent> {
        let out = self
            .slots
            .values_mut()
            .filter(|s| s.held.is_some() && now >= s.last + INTERVAL)
            .filter_map(|s| s.release(now))
            .collect();
        self.slots.retain(|_, s| s.held.is_some() || now < s.last + INTERVAL);
        out
    }

    /// Every held event at once (the stop: the last state is reported).
    pub fn finish(&mut self, now: Instant) -> Vec<NewEvent> {
        let out = self.slots.values_mut().filter_map(|s| s.release(now)).collect();
        self.slots.clear();
        out
    }

    /// When the next held event is due.
    pub fn next_due(&self) -> Option<Instant> {
        self.slots
            .values()
            .filter(|s| s.held.is_some())
            .map(|s| s.last + INTERVAL)
            .min()
    }
}

impl Slot {
    /// The held changes as one event: `old` the state last reported, `new`
    /// the current one, `changes` their number.
    fn release(&mut self, now: Instant) -> Option<NewEvent> {
        let (mut e, count) = self.held.take()?;
        let reported = self.reported.take();
        if let Some((old, new, changes)) = states(&mut e.body) {
            *old = reported;
            *changes = Some(count);
            self.reported = new.clone();
        }
        if count > 1 {
            e.message = format!("{} ({count} changes since the last report)", e.message);
        }
        self.last = now;
        Some(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::ObjectKind;

    fn detection(active: bool) -> NewEvent {
        let s = |on: bool| Value::from(if on { "active" } else { "ended" });
        NewEvent::new(
            EventBody::DetectionChanged {
                old: Some(s(!active)),
                new: Some(s(active)),
                changes: None,
            },
            if active { "detected" } else { "cleared" },
        )
        .object(Object::new(ObjectKind::Rule, "r"))
        .code(Code::ForeignRuleInRange, Vec::new())
    }

    fn offload(state: &str) -> NewEvent {
        NewEvent::new(
            EventBody::OffloadChanged {
                old: None,
                new: Some(Value::from(state)),
                changes: None,
            },
            format!("offload {state}"),
        )
        .object(Object::new(ObjectKind::Offload, "offload"))
    }

    fn parts(e: &NewEvent) -> (Option<Value>, Option<Value>, Option<u32>) {
        let mut b = e.body.clone();
        let (o, n, c) = states(&mut b).unwrap();
        (o.clone(), n.clone(), *c)
    }

    /// FR-EV-4: the first change at once, the later ones as one event 10 s
    /// after the previous, with the previously reported state, the current
    /// one and the count; a return to the reported state still reported.
    #[test]
    fn changes_within_ten_seconds_become_one_event() {
        let t0 = Instant::now();
        let mut d = Damper::default();
        let first = d.admit(detection(true), t0).expect("the first change at once");
        assert_eq!(parts(&first), (Some("ended".into()), Some("active".into()), Some(1)));
        for i in 1..=4u64 {
            assert!(d.admit(detection(i % 2 == 0), t0 + Duration::from_secs(i)).is_none());
        }
        assert_eq!(d.next_due(), Some(t0 + INTERVAL));
        assert!(d.due(t0 + Duration::from_secs(9)).is_empty());
        let back = d.due(t0 + INTERVAL);
        assert_eq!(back.len(), 1);
        assert_eq!(
            parts(&back[0]),
            (Some("active".into()), Some("active".into()), Some(4)),
            "back at the reported state, with its count"
        );
        assert!(back[0].message.ends_with("(4 changes since the last report)"));
        // The next change waits 10 s from that event.
        assert!(d.admit(detection(false), t0 + Duration::from_secs(12)).is_none());
        assert_eq!(d.next_due(), Some(t0 + INTERVAL * 2));
        let end = d.due(t0 + INTERVAL * 2);
        assert_eq!(parts(&end[0]), (Some("active".into()), Some("ended".into()), Some(1)));
        assert_eq!(end[0].message, "cleared");
        // Quiet for 10 s: forgotten, the next change at once.
        assert!(d.due(t0 + INTERVAL * 3).is_empty());
        assert!(d.slots.is_empty());
        assert!(d.admit(detection(true), t0 + INTERVAL * 3).is_some());
    }

    /// A change arriving once the object's 10 s have passed releases what
    /// was held merged with it, at once.
    #[test]
    fn a_late_change_releases_the_held_ones_with_it() {
        let t0 = Instant::now();
        let mut d = Damper::default();
        d.admit(offload("suspended"), t0).unwrap();
        assert!(d.admit(offload("active"), t0 + Duration::from_secs(1)).is_none());
        let e = d.admit(offload("suspended"), t0 + Duration::from_secs(11)).unwrap();
        assert_eq!(parts(&e), (Some("suspended".into()), Some("suspended".into()), Some(2)));
        assert!(d.next_due().is_none());
    }

    /// Objects are damped apart: another finding's code, another object,
    /// and every other type pass at once.
    #[test]
    fn objects_and_types_are_apart() {
        let t0 = Instant::now();
        let mut d = Damper::default();
        assert!(d.admit(detection(true), t0).is_some());
        let other = detection(true).object(Object::new(ObjectKind::Rule, "s"));
        assert!(d.admit(other, t0).is_some());
        let code = detection(true).code(Code::ForeignRouteInRange, Vec::new());
        assert!(d.admit(code, t0).is_some());
        assert!(d.admit(offload("active"), t0).is_some());
        let plain = NewEvent::new(EventBody::daemon_stopping(), "stopping");
        assert!(d.admit(plain.clone(), t0).is_some());
        assert!(d.admit(plain, t0).is_some());
        assert!(d.admit(detection(false), t0).is_none());
        let last = d.finish(t0 + Duration::from_secs(1));
        assert_eq!(last.len(), 1, "the stop reports the held state");
        assert!(d.next_due().is_none());
    }
}
