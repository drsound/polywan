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
use crate::events::{EventBody, FindingChange, NewEvent};

/// The least time between two events of one object (FR-EV-4).
pub const INTERVAL: Duration = Duration::from_secs(10);

/// An object of FR-EV-4.
pub type Key = (EventType, Option<Code>, Object);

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

/// The `old`, `new` and `changes` of a type FR-EV-4 damps, `None` for
/// another type.
pub fn states(body: &EventBody) -> Option<(&Option<Value>, &Option<Value>, Option<u32>)> {
    match body {
        EventBody::DetectionChanged { old, new, changes } | EventBody::OffloadChanged { old, new, changes } => {
            Some((old, new, *changes))
        }
        _ => None,
    }
}

/// [`states`], to be written.
fn states_mut(body: &mut EventBody) -> Option<(&mut Option<Value>, &mut Option<Value>, &mut Option<u32>)> {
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

/// The object of a damped event, `None` for another type: what
/// [`Damper::emitted`] takes once the event is written.
pub fn damped_key(e: &NewEvent) -> Option<Key> {
    states(&e.body).map(|_| key(e))
}

impl Damper {
    /// Admits one event at `now`: what to emit now, in order. An event of
    /// another type passes; a damped one is emitted when its object had no
    /// event in the last 10 s, otherwise held, merged with what was held.
    pub fn admit(&mut self, mut e: NewEvent, now: Instant) -> Option<NewEvent> {
        if states(&e.body).is_none() {
            return Some(e);
        }
        let k = key(&e);
        match self.slots.get_mut(&k) {
            Some(slot) if slot.held.is_some() || now < slot.last + INTERVAL => {
                let count = slot.held.as_ref().map_or(0, |(_, n)| *n) + 1;
                if let Some((held, _)) = &slot.held {
                    merge(&held.findings, &mut e.findings);
                }
                slot.held = Some((e, count));
                if now >= slot.last + INTERVAL {
                    return slot.release(now);
                }
                None
            }
            _ => {
                if let Some((_, new, changes)) = states_mut(&mut e.body) {
                    *changes = Some(1);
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
            .filter(|s| now >= s.last + INTERVAL)
            .filter_map(|s| s.release(now))
            .collect();
        self.slots.retain(|_, s| s.held.is_some() || now < s.last + INTERVAL);
        out
    }

    /// The event of object `k` was written at `at`, after its admission or
    /// release: its 10 s count from there. The event's time is taken when
    /// it is written, which under load came 78 ms after the release (AS-87
    /// on min: events 9.924 s apart by their times); counted from the
    /// release, two events' times could be less than 10 s apart.
    pub fn emitted(&mut self, k: &Key, at: Instant) {
        if let Some(slot) = self.slots.get_mut(k) {
            slot.last = slot.last.max(at);
        }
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

/// The finding changes of a held event merged into those of the next
/// (FR-EV-2, FR-EV-4): per code and object, the previous state from the
/// earlier event and the current one from the later.
fn merge(earlier: &[FindingChange], later: &mut Vec<FindingChange>) {
    for c in earlier {
        match later.iter_mut().find(|l| l.code == c.code && l.object == c.object) {
            Some(l) => l.old = c.old,
            None => later.push(c.clone()),
        }
    }
    later.sort_by(|a, b| (a.code, &a.object).cmp(&(b.code, &b.object)));
}

impl Slot {
    /// The held changes as one event: `old` the state last reported, `new`
    /// the current one, `changes` their number.
    fn release(&mut self, now: Instant) -> Option<NewEvent> {
        let (mut e, count) = self.held.take()?;
        let reported = self.reported.take();
        if let Some((old, new, changes)) = states_mut(&mut e.body) {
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
        let (o, n, c) = states(&e.body).unwrap();
        (o.clone(), n.clone(), c)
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

    /// The 10 s count from the event's writing when it comes after its
    /// release (AS-87 on min: written 78 ms late, the next event 9.924 s
    /// after it by their times).
    #[test]
    fn the_interval_counts_from_the_writing() {
        let t0 = Instant::now();
        let late = Duration::from_millis(78);
        let mut d = Damper::default();
        let first = d.admit(detection(true), t0).unwrap();
        d.emitted(&damped_key(&first).unwrap(), t0 + late);
        assert!(d.admit(detection(false), t0 + Duration::from_secs(1)).is_none());
        assert_eq!(d.next_due(), Some(t0 + late + INTERVAL));
        assert!(d.due(t0 + INTERVAL).is_empty(), "not 10 s after the writing");
        let held = d.due(t0 + late + INTERVAL).pop().unwrap();
        d.emitted(&damped_key(&held).unwrap(), t0 + late * 2 + INTERVAL);
        assert!(
            d.admit(detection(true), t0 + INTERVAL + Duration::from_secs(1))
                .is_none()
        );
        assert_eq!(d.next_due(), Some(t0 + late * 2 + INTERVAL * 2));
        // Another type has no key; an earlier instant moves nothing.
        assert!(
            damped_key(&NewEvent::new(
                EventBody::DaemonStopping {
                    signal: "TERM".into(),
                    on_shutdown: crate::doc::OnShutdown::Keep,
                },
                "stopping",
            ))
            .is_none()
        );
        d.emitted(&damped_key(&held).unwrap(), t0);
        assert_eq!(d.next_due(), Some(t0 + late * 2 + INTERVAL * 2));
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

    /// Held events' finding changes are merged per code and object: the
    /// previous state from the first, the current from the last.
    #[test]
    fn held_finding_changes_are_merged() {
        use crate::doc::Severity;
        let t0 = Instant::now();
        let mut d = Damper::default();
        let change = |code, old, new| FindingChange {
            code,
            object: Object::new(ObjectKind::Interface, "eth0"),
            old,
            new,
        };
        let with = |e: NewEvent, f: Vec<FindingChange>| NewEvent { findings: f, ..e };
        d.admit(offload("active"), t0).unwrap();
        let w = Some(Severity::Warning);
        let a = with(offload("suspended"), vec![change(Code::OffloadNfqueue, None, w)]);
        assert!(d.admit(a, t0 + Duration::from_secs(1)).is_none());
        let b = with(
            offload("suspended"),
            vec![
                change(Code::OffloadNfqueue, w, None),
                change(Code::OffloadMarkWrite, None, w),
            ],
        );
        assert!(d.admit(b, t0 + Duration::from_secs(2)).is_none());
        let e = d.due(t0 + INTERVAL).pop().unwrap();
        assert_eq!(
            e.findings,
            vec![
                change(Code::OffloadNfqueue, None, None),
                change(Code::OffloadMarkWrite, None, w)
            ]
        );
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
        let plain = NewEvent::new(
            EventBody::DaemonStopping {
                signal: "TERM".into(),
                on_shutdown: crate::doc::OnShutdown::Keep,
            },
            "stopping",
        );
        assert!(d.admit(plain.clone(), t0).is_some());
        assert!(d.admit(plain, t0).is_some());
        assert!(d.admit(detection(false), t0).is_none());
        assert_eq!(d.next_due(), Some(t0 + INTERVAL));
    }
}
