//! `detection_changed`, the lifecycle event of the findings whose row in
//! FR-API-8 names no state event (SPEC.md FR-EV-1, FR-EV-4, FR-ROUTE-10).
//!
//! The State derives these events at each publication of the status, from
//! the complete set of active findings: a finding is in the status no later
//! than its event (FR-API-7), and every slot that holds findings only
//! replaces them. The findings of one object are one **incident**, whose
//! identity (the damping object of FR-EV-4) is the code that opened it:
//! the earliest `since`, ties broken by the code's order in FR-API-8. The
//! identity is kept while any of its codes remains, and for 10 s after the
//! incident ends, so that a close and a reopen under another code within
//! the damping interval stay one object.
//!
//! An incident changes materially when its severity (the highest of its
//! members'), its related codes, or the substance of a member's diagnosis
//! or remedy change ([`Finding::substance`]); a change of counts, ages or
//! times alone is not material. Codes whose lifecycle is a state event
//! (`overlay_changed`, `vpn_default_changed`, `offload_changed`) stay on
//! their own events and appear only among the related codes of an
//! incident on the same object.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use tokio::time::Instant;

use crate::damp::INTERVAL;
use crate::doc::{Code, EventType, Finding, Object, Severity};
use crate::events::{EventBody, NewEvent};

/// Whether `code`'s lifecycle event is `detection_changed`.
pub fn detection(code: Code) -> bool {
    code.meta().lifecycle == Some(EventType::DetectionChanged)
}

/// What a material change compares.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signature {
    severity: Severity,
    related: BTreeSet<Code>,
    /// Each member's code and substance.
    members: BTreeMap<Code, String>,
}

#[derive(Debug)]
struct Incident {
    /// The code that opened it: its identity.
    code: Code,
    /// What was last observed (the last state while it is ended).
    signature: Signature,
    /// The summary of its leading member, for the message.
    summary: String,
    /// When it ended; `None` while active.
    ended: Option<Instant>,
}

/// The incidents of the running daemon.
#[derive(Debug, Default)]
pub struct Incidents {
    by_object: BTreeMap<Object, Incident>,
}

/// The state `old` or `new` reports: `{"state": "active" | "ended",
/// "severity": ...}`; an ended incident keeps the severity it had.
fn state(active: bool, severity: Severity) -> Value {
    json!({"state": if active { "active" } else { "ended" }, "severity": severity})
}

impl Incidents {
    /// The `detection_changed` events of `findings` (every active finding)
    /// against what was last observed, at `now`.
    pub fn observe(&mut self, findings: &[Finding], now: Instant) -> Vec<NewEvent> {
        let mut members: BTreeMap<&Object, Vec<&Finding>> = BTreeMap::new();
        let mut others: BTreeMap<&Object, BTreeSet<Code>> = BTreeMap::new();
        for f in findings {
            if detection(f.code()) {
                members.entry(f.object()).or_default().push(f);
            } else if f.code().meta().lifecycle.is_some() {
                others.entry(f.object()).or_default().insert(f.code());
            }
        }
        let mut out = Vec::new();
        for (object, mut fs) in members {
            fs.sort_by(|a, b| (a.severity(), a.since(), a.code()).cmp(&(b.severity(), b.since(), b.code())));
            let signature = Signature {
                severity: fs.iter().map(|f| f.severity()).min().unwrap_or(Severity::Info),
                related: fs
                    .iter()
                    .flat_map(|f| f.related_codes().iter().copied().chain([f.code()]))
                    .chain(others.get(object).into_iter().flatten().copied())
                    .collect(),
                members: fs.iter().map(|f| (f.code(), f.substance().into_owned())).collect(),
            };
            let summary = fs[0].summary().to_owned();
            match self.by_object.get_mut(object) {
                Some(inc) => {
                    let reopened = inc.ended.take().is_some();
                    if reopened || inc.signature != signature {
                        let old = state(!reopened, inc.signature.severity);
                        inc.signature = signature;
                        inc.summary = summary;
                        let verb = if reopened { "detected" } else { "changed" };
                        out.push(event(object, inc, Some(old), true, verb));
                    }
                }
                None => {
                    let code = fs
                        .iter()
                        .min_by(|a, b| (a.since(), a.code()).cmp(&(b.since(), b.code())))
                        .map_or(fs[0].code(), |f| f.code());
                    let inc = Incident {
                        code,
                        signature,
                        summary,
                        ended: None,
                    };
                    out.push(event(object, &inc, None, true, "detected"));
                    self.by_object.insert(object.clone(), inc);
                }
            }
        }
        let active: BTreeSet<Object> = findings
            .iter()
            .filter(|f| detection(f.code()))
            .map(|f| f.object().clone())
            .collect();
        for (object, inc) in self.by_object.iter_mut().filter(|(o, _)| !active.contains(*o)) {
            if inc.ended.is_none() {
                inc.ended = Some(now);
                let old = state(true, inc.signature.severity);
                out.push(event(object, inc, Some(old), false, "cleared"));
            }
        }
        self.by_object
            .retain(|_, inc| inc.ended.is_none_or(|t| now < t + INTERVAL));
        out
    }
}

/// The event of `inc` on `object`: `new` its current state.
fn event(object: &Object, inc: &Incident, old: Option<Value>, active: bool, verb: &str) -> NewEvent {
    let related: Vec<Code> = inc
        .signature
        .related
        .iter()
        .copied()
        .filter(|c| *c != inc.code)
        .collect();
    NewEvent::new(
        EventBody::DetectionChanged {
            old,
            new: Some(state(active, inc.signature.severity)),
            changes: None,
        },
        format!("{} {verb}: {}", inc.code.as_str(), inc.summary),
    )
    .object(object.clone())
    .code(inc.code, related)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::doc::ObjectKind;

    fn rule(name: &str) -> Object {
        Object::new(ObjectKind::Rule, name)
    }

    fn finding(code: Code, severity: Severity, object: &Object, since: &str, summary: &str) -> Finding {
        Finding::new(code, severity, object.clone(), summary, "detail", since.to_owned()).unwrap()
    }

    fn states(e: &NewEvent) -> (Option<Value>, Option<Value>) {
        match &e.body {
            EventBody::DetectionChanged { old, new, .. } => (old.clone(), new.clone()),
            _ => panic!("not detection_changed"),
        }
    }

    /// An appearance (`old` null), an immaterial change (none), a material
    /// one (the substance), and the end keeping its severity.
    #[test]
    fn appearance_change_and_end() {
        let t0 = Instant::now();
        let r = rule("r");
        let mut inc = Incidents::default();
        let f = finding(Code::ForeignRuleInRange, Severity::Degraded, &r, "t1", "rule in range");
        let e = inc.observe(std::slice::from_ref(&f), t0);
        assert_eq!(e.len(), 1);
        assert_eq!(states(&e[0]), (None, Some(state(true, Severity::Degraded))));
        assert_eq!(e[0].code, Some(Code::ForeignRuleInRange));
        assert!(
            e[0].message
                .starts_with("foreign_rule_in_range detected: rule in range")
        );
        assert!(inc.observe(std::slice::from_ref(&f), t0).is_empty(), "nothing changed");
        let counted = f.clone().with_substance("rule in range");
        let g = finding(
            Code::ForeignRuleInRange,
            Severity::Degraded,
            &r,
            "t1",
            "3 rules in range",
        )
        .with_substance("rule in range");
        assert!(
            inc.observe(&[counted], t0).len() == 1,
            "the substance key replaced the texts once"
        );
        assert!(inc.observe(&[g], t0).is_empty(), "a count alone is not material");
        let e = inc.observe(&[], t0);
        assert_eq!(
            states(&e[0]),
            (
                Some(state(true, Severity::Degraded)),
                Some(state(false, Severity::Degraded))
            )
        );
        assert!(e[0].message.contains("cleared"));
    }

    /// Two codes on one object are one incident: the first is its identity
    /// and stays it when it ends while the other remains; the related
    /// codes and the aggregate severity follow the members.
    #[test]
    fn several_codes_are_one_incident() {
        let t0 = Instant::now();
        let r = rule("r");
        let mut inc = Incidents::default();
        let a = finding(Code::ForeignRuleInRange, Severity::Degraded, &r, "t1", "a");
        let b = finding(Code::ForeignMarkWriter, Severity::Warning, &r, "t2", "b");
        inc.observe(std::slice::from_ref(&a), t0);
        let e = inc.observe(&[a.clone(), b.clone()], t0);
        assert_eq!(e.len(), 1, "one incident");
        assert_eq!(e[0].code, Some(Code::ForeignRuleInRange));
        assert_eq!(e[0].related, vec![Code::ForeignMarkWriter]);
        let e = inc.observe(std::slice::from_ref(&b), t0);
        assert_eq!(e[0].code, Some(Code::ForeignRuleInRange), "the identity stays");
        assert_eq!(e[0].related, vec![Code::ForeignMarkWriter]);
        assert_eq!(
            states(&e[0]),
            (
                Some(state(true, Severity::Degraded)),
                Some(state(true, Severity::Warning))
            ),
            "the severity follows the members"
        );
    }

    /// A close and a reopen under another code within 10 s keep the
    /// identity; after 10 s a new incident opens under its own code.
    #[test]
    fn a_quick_reopen_keeps_the_identity() {
        let t0 = Instant::now();
        let r = rule("r");
        let mut inc = Incidents::default();
        inc.observe(
            &[finding(Code::ForeignRuleInRange, Severity::Degraded, &r, "t1", "a")],
            t0,
        );
        inc.observe(&[], t0);
        let b = finding(Code::ForeignMarkWriter, Severity::Warning, &r, "t3", "b");
        let e = inc.observe(std::slice::from_ref(&b), t0 + Duration::from_secs(5));
        assert_eq!(e[0].code, Some(Code::ForeignRuleInRange));
        assert_eq!(
            states(&e[0]),
            (
                Some(state(false, Severity::Degraded)),
                Some(state(true, Severity::Warning))
            )
        );
        inc.observe(&[], t0 + Duration::from_secs(6));
        inc.observe(&[], t0 + Duration::from_secs(17));
        let e = inc.observe(&[b], t0 + Duration::from_secs(17));
        assert_eq!(e[0].code, Some(Code::ForeignMarkWriter));
        assert_eq!(states(&e[0]).0, None);
    }

    /// A finding's own related codes (FR-ROUTE-10: the VPN default the
    /// kill switch keeps unused) are the incident's; a state-event code
    /// alone gives no `detection_changed`.
    #[test]
    fn related_codes_and_state_event_codes() {
        let t0 = Instant::now();
        let mut inc = Incidents::default();
        let vpn = Finding::new(
            Code::VpnDefaultBlocked,
            Severity::Warning,
            Object::family(crate::model::Family::V4),
            "blocked",
            "the detail",
            "t1".into(),
        )
        .unwrap();
        assert!(inc.observe(std::slice::from_ref(&vpn), t0).is_empty());
        let egress = Finding::new(
            Code::UnmanagedEgressInterface,
            Severity::Warning,
            Object::new(ObjectKind::Interface, "wg0"),
            "egress",
            "the detail",
            "t2".into(),
        )
        .unwrap()
        .related([Code::VpnDefaultBlocked]);
        let e = inc.observe(&[vpn, egress], t0);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].code, Some(Code::UnmanagedEgressInterface));
        assert_eq!(e[0].related, vec![Code::VpnDefaultBlocked]);
    }
}
