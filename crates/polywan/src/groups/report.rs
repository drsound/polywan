//! What the State makes of the groups task's snapshot (FR-GRP-1,
//! FR-GRP-2): the status section of FR-API-6, the findings of FR-API-8,
//! the `group_attachment_failed` events and the metrics' numbers.

use crate::doc::finding::logged;
use crate::doc::{Code, Finding, Object, ObjectKind, Severity, UnattachedReason};
use crate::events::{EventBody, NewEvent};
use crate::status::{AttachedCgroup, GroupStatus, GroupsAvailability, GroupsStatus, ServiceStatus};

use super::manager::Link;
use super::runtime::{Availability, Failure, ServiceAttachment, Snapshot};

/// The degradation reasons the groups' findings can raise.
pub const DEGRADING: [Code; 5] = [
    Code::ConfigInvalid,
    Code::GroupsUnavailable,
    Code::GroupConflict,
    Code::ServiceUnattached,
    Code::HandshakeMismatch,
];

/// The status section.
pub fn status(s: &Snapshot) -> GroupsStatus {
    let availability = match &s.tested {
        None => GroupsAvailability {
            state: "not_tested",
            ..GroupsAvailability::default()
        },
        Some(t) => {
            let (state, transient) = match t.availability {
                Availability::Available => ("available", None),
                Availability::Unavailable { .. } => ("unavailable", Some(false)),
                Availability::Transient { .. } => ("unavailable", Some(true)),
            };
            GroupsAvailability {
                state,
                reason: t.availability.text(),
                transient,
                invocation: Some(t.invocation.word()),
                at: Some(t.at.clone()),
            }
        }
    };
    GroupsStatus {
        availability,
        groups: s
            .groups
            .iter()
            .map(|g| GroupStatus {
                key: g.key.to_string(),
                number: g.number.get(),
                unit: matches!(g.key, crate::model::GroupKey::Unit(_)).then(|| g.designates.clone()),
                attached: g
                    .attached
                    .iter()
                    .map(|a| AttachedCgroup {
                        cgroup: a.cgroup.clone(),
                        unit: a.unit.clone(),
                        in_place: a.in_place,
                        coverage_unknown: a.coverage_unknown,
                        since: a.since.clone(),
                    })
                    .collect(),
                pending: g.pending.clone(),
                failed: g.failed.clone(),
            })
            .collect(),
        services: s
            .services
            .iter()
            .map(|v| {
                let (attachment, reason) = match &v.attachment {
                    ServiceAttachment::Attached => ("attached", None),
                    ServiceAttachment::AttachedInPlace => ("attached_in_place", None),
                    ServiceAttachment::CoverageUnknown => ("coverage_unknown", None),
                    ServiceAttachment::Unattached(r) => ("unattached", *r),
                    ServiceAttachment::KeptFromStarting => ("kept_from_starting", None),
                    ServiceAttachment::Stopped => ("stopped", None),
                };
                ServiceStatus {
                    unit: v.unit.clone(),
                    group: v.key.to_string(),
                    attachment,
                    reason,
                    handshake: v.handshake.map(super::effective::State::word),
                }
            })
            .collect(),
        ..GroupsStatus::default()
    }
}

fn unavailable_texts(s: &Snapshot) -> Option<(String, String)> {
    let tested = s.tested.as_ref();
    match tested.map(|t| &t.availability) {
        Some(Availability::Unavailable { missing, reason }) => Some((
            "groups are unavailable: local policies on groups do not apply".to_owned(),
            format!(
                "{}. Sockets of the groups' programs and services are not marked, so their policies are skipped (falling-through ones) or their services refused (terminal ones). The test said: {reason}",
                capitalised(missing.remedy())
            ),
        )),
        Some(Availability::Transient { reason }) => Some((
            "groups are unavailable for now: their test failed and is retried".to_owned(),
            format!(
                "Nothing to do unless it lasts: PolyWAN runs the groups' test again with growing intervals up to a minute. The test failed with: {reason}. Until it passes, group policies do not apply."
            ),
        )),
        _ if s.bus_missing => Some((
            "groups selected by unit are unavailable: the system message bus is missing".to_owned(),
            format!(
                "Install and enable D-Bus (on Debian: apt install dbus), then restart PolyWAN. PolyWAN asks systemd for the services' and slices' control groups through the system bus, whose socket {} does not exist.",
                super::manager::BUS_SOCKET
            ),
        )),
        _ => None,
    }
}

fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// The findings the status shows.
pub fn findings(s: &Snapshot, since: &str) -> Vec<Finding> {
    let mut v = Vec::new();
    let since = since.to_owned();
    if let Some((summary, detail)) = unavailable_texts(s) {
        v.extend(logged(Finding::new(
            Code::GroupsUnavailable,
            Severity::Degraded,
            Object::daemon(),
            summary,
            detail,
            since.clone(),
        )));
    }
    for c in &s.conflicts {
        v.extend(logged(Finding::new(
            Code::GroupConflict,
            Severity::Degraded,
            Object::group(&c.group.to_string()),
            format!("group {} is not attached: its control group nests with group {}'s", c.group, c.with),
            format!(
                "Keep the policies of one of the two groups, or move the unit out of the other's slice (Slice= in its unit). {} ({}) is the same as, or inside or around, {} ({}), already attached; a program on a nested control group would mark its sockets before the other's, so PolyWAN keeps the existing attachment and does not make this one.",
                c.cgroup, c.group, c.with_cgroup, c.with
            ),
            since.clone(),
        )));
    }
    for h in &s.holds_own {
        // Decision 40 (c): the error online check-config shows, kept in
        // the status while the group stays unattached.
        let unit = match &h.group {
            crate::model::GroupKey::Unit(u) => u.as_str(),
            _ => "",
        };
        v.extend(logged(Finding::new(
            Code::ConfigInvalid,
            Severity::Degraded,
            Object::group(&h.group.to_string()),
            format!("group {} is not attached: {unit} holds PolyWAN itself", h.group),
            format!(
                "Name a slice that does not hold polywan.service, or the services themselves, in unit = \"{unit}\", then run polywan reload. {} contains PolyWAN's own control group ({}): attaching it would send PolyWAN's own connections (line checks, DNS, email) through this group's policies, so PolyWAN leaves it unattached, and its processes follow none of the group's policies until the configuration is corrected. polywan check-config shows the same error.",
                h.cgroup, h.own
            ),
            since.clone(),
        )));
    }
    for f in &s.failures {
        if f.reason == crate::doc::AttachmentFailure::GroupConflict {
            continue;
        }
        v.extend(logged(Finding::new(
            Code::GroupAttachmentFailed,
            Severity::Warning,
            Object::group(&f.key.to_string()),
            format!("group {} cannot be attached to {}", f.key, f.cgroup),
            format!(
                "PolyWAN retries it with growing intervals up to a minute; check the kernel log if it lasts. The attachment failed: {}",
                f.detail
            ),
            since.clone(),
        )));
    }
    for sv in &s.services {
        if let Some(h) = sv.handshake.filter(|h| *h != super::effective::State::Effective) {
            v.extend(logged(Finding::new(
                Code::HandshakeMismatch,
                Severity::Degraded,
                Object::service(&sv.unit),
                format!(
                    "{}'s start-up handshake {}: its next starts are not protected",
                    sv.unit,
                    h.phrase()
                ),
                h.explanation(&sv.unit),
                since.clone(),
            )));
        }
        match &sv.attachment {
            ServiceAttachment::AttachedInPlace => v.extend(logged(Finding::new(
                Code::ServiceAttachedInPlace,
                Severity::Info,
                Object::service(&sv.unit),
                format!("{} was attached while running: its older connections are not in group {}", sv.unit, sv.key),
                format!(
                    "Restart {} so that every connection it makes is in its group: its sockets created before PolyWAN attached it keep their path{}.",
                    sv.unit,
                    if sv.terminal {
                        ", which matters for its terminal policy"
                    } else {
                        ""
                    }
                ),
                since.clone(),
            ))),
            ServiceAttachment::CoverageUnknown => v.extend(logged(Finding::new(
                Code::CoverageUnknown,
                Severity::Warning,
                Object::service(&sv.unit),
                format!("{}: whether all its connections are in group {} is unknown", sv.unit, sv.key),
                format!(
                    "Restart {} if its connections must all follow its group's policies. PolyWAN found its attachment after a crash without the record of when it was made, so sockets older than it may be unmarked.",
                    sv.unit
                ),
                since.clone(),
            ))),
            ServiceAttachment::Unattached(reason) => {
                let why = match reason {
                    Some(UnattachedReason::GroupsUnavailable) => "groups are unavailable",
                    Some(UnattachedReason::GroupConflict) => {
                        "another group covers it (a second configured name of it, or a slice around it)"
                    }
                    Some(UnattachedReason::ManagerUnreachable) => "the system manager does not answer",
                    Some(UnattachedReason::NotReloaded) => "it is not registered in the running configuration",
                    None => "its attachment failed and is retried",
                };
                let severity = if sv.terminal { Severity::Degraded } else { Severity::Warning };
                v.extend(logged(Finding::new(
                    Code::ServiceUnattached,
                    severity,
                    Object::service(&sv.unit),
                    format!("{} runs outside group {}: {why}", sv.unit, sv.key),
                    format!(
                        "Restart {} once the cause is gone, so that it starts in its group. Its connections do not follow the group's policies{}.",
                        sv.unit,
                        if sv.terminal {
                            ", its terminal policy included"
                        } else {
                            ""
                        }
                    ),
                    since.clone(),
                )));
            }
            ServiceAttachment::KeptFromStarting => v.extend(logged(Finding::new(
                Code::ServiceKeptFromStarting,
                Severity::Warning,
                Object::service(&sv.unit),
                format!("{} was kept from starting by its PolyWAN handshake", sv.unit),
                format!(
                    "Start {} again once PolyWAN can attach it to group {} (its journal says why it could not). Its last start was stopped because PolyWAN refused its handshake, or could not attach it while its handshake has --fail-closed; with Restart= its start limit may already be exhausted (systemctl reset-failed {} clears it).",
                    sv.unit, sv.key, sv.unit
                ),
                since.clone(),
            ))),
            ServiceAttachment::Attached | ServiceAttachment::Stopped => {}
        }
    }
    if !s.foreign.is_empty() {
        v.extend(logged(Finding::new(
            Code::ForeignBpfPin,
            Severity::Warning,
            Object::daemon(),
            format!(
                "{} file(s) in {} are not PolyWAN's",
                s.foreign.len(),
                super::pins::dir().display()
            ),
            format!(
                "Remove them if nothing of yours uses them: PolyWAN leaves them alone. Found at startup: {}.",
                s.foreign.join(", ")
            ),
            since,
        )));
    }
    v
}

/// A reload's failed step from its handshake check (FR-CFG-7): a mismatch
/// under `handshake_mismatch`, a failed manager reload or reading under
/// `apply_failed` of kind `systemd`.
pub fn failed_step(f: &super::effective::Failed) -> Option<crate::doc::CheckFinding> {
    use super::effective::Failed;
    use crate::doc::{Channel, CheckFinding, CheckSeverity};
    let (code, object, message, detail) = match f {
        Failed::Mismatch { unit, state } => (
            Code::HandshakeMismatch,
            Object::service(unit),
            format!("{unit}'s start-up handshake {}", state.phrase()),
            state.explanation(unit),
        ),
        Failed::ManagerReload(e) => (
            Code::ApplyFailed,
            Object::new(ObjectKind::Artifact, crate::doc::StepKind::Systemd.as_str()),
            "Manager.Reload() failed".to_owned(),
            format!("Run systemctl daemon-reload, then check polywan status. The system manager answered: {e}"),
        ),
        Failed::Read(e) => (
            Code::ApplyFailed,
            Object::new(ObjectKind::Artifact, crate::doc::StepKind::Systemd.as_str()),
            "reading the registered services' handshakes failed".to_owned(),
            format!("Check polywan status once the system manager answers: {e}"),
        ),
    };
    logged(CheckFinding::new(
        Channel::FailedStep,
        code,
        CheckSeverity::Error,
        object,
        message,
        detail,
    ))
}

/// The `group_attachment_failed` event of a new failure (FR-EV-1).
pub fn event(f: &Failure) -> NewEvent {
    let mut message = format!("group {} cannot be attached to {}", f.key, f.cgroup);
    if let Some(e) = f.errno {
        message += &format!(" (errno {e})");
    }
    NewEvent::new(
        EventBody::GroupAttachmentFailed {
            cgroup: Some(f.cgroup.clone()),
            unit: f.unit.clone(),
            reason: Some(f.reason),
            errno: f.errno,
        },
        message,
    )
    .object(Object::group(&f.key.to_string()))
}

/// Whether the system manager connection is lost while `unit` groups need
/// it (logged once per change by the State).
pub fn manager_lost(s: &Snapshot) -> bool {
    s.link == Some(Link::Unreachable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::runtime::{Conflict, ServiceView, Tested};
    use crate::model::GroupKey;

    #[test]
    fn as88_findings_follow_the_snapshot() {
        let key = GroupKey::Unit("a.service".into());
        let s = Snapshot {
            tested: Some(Tested {
                availability: Availability::Available,
                invocation: crate::groups::runtime::Invocation::Startup,
                at: String::new(),
            }),
            conflicts: vec![Conflict {
                group: key.clone(),
                cgroup: "/s.slice/a.service".into(),
                with: GroupKey::Unit("s.slice".into()),
                with_cgroup: "/s.slice".into(),
            }],
            services: vec![ServiceView {
                unit: "a.service".into(),
                key: key.clone(),
                terminal: true,
                attachment: ServiceAttachment::Unattached(Some(UnattachedReason::GroupConflict)),
                handshake: Some(crate::groups::effective::State::Shadowed),
            }],
            foreign: vec!["x".into()],
            ..Snapshot::default()
        };
        let f = findings(&s, "2026-11-12T00:00:00Z");
        let codes: Vec<Code> = f.iter().map(Finding::code).collect();
        assert_eq!(
            codes,
            vec![
                Code::GroupConflict,
                Code::HandshakeMismatch,
                Code::ServiceUnattached,
                Code::ForeignBpfPin
            ]
        );
        assert_eq!(f[1].severity(), Severity::Degraded, "a mismatch degrades");
        assert_eq!(f[2].severity(), Severity::Degraded, "a terminal group's service");
        let st = status(&s);
        assert_eq!(st.availability.state, "available");
        assert_eq!(st.services[0].attachment, "unattached");
        assert_eq!(st.services[0].reason, Some(UnattachedReason::GroupConflict));
        assert_eq!(st.services[0].handshake, Some("shadowed"));
        // A reload's failed steps: the mismatch, a failed manager reload.
        use crate::groups::effective::{Failed, State};
        let m = failed_step(&Failed::Mismatch {
            unit: "a.service".into(),
            state: State::Ignored,
        })
        .unwrap();
        assert_eq!(serde_json::to_value(&m).unwrap()["code"], "handshake_mismatch");
        let r = failed_step(&Failed::ManagerReload("x".into())).unwrap();
        assert_eq!(serde_json::to_value(&r).unwrap()["code"], "apply_failed");
    }

    #[test]
    fn fr_grp_1_a_slice_holding_polywan_is_config_invalid_in_the_status() {
        let s = Snapshot {
            holds_own: vec![crate::groups::runtime::HoldsOwn {
                group: GroupKey::Unit("user-0.slice".into()),
                cgroup: "/user.slice/user-0.slice".into(),
                own: "/user.slice/user-0.slice/session-1.scope".into(),
            }],
            ..Snapshot::default()
        };
        let f = findings(&s, "2026-11-13T00:00:00Z");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].code(), Code::ConfigInvalid);
        assert_eq!(f[0].severity(), Severity::Degraded);
        let v = serde_json::to_value(&f[0]).unwrap();
        assert_eq!(v["object"]["kind"], "group");
        assert_eq!(v["feature"], "groups");
        assert!(DEGRADING.contains(&Code::ConfigInvalid));
    }

    #[test]
    fn fr_grp_1_no_bus_is_reported_with_its_remedy() {
        let s = Snapshot {
            bus_missing: true,
            tested: Some(Tested {
                availability: Availability::Available,
                invocation: crate::groups::runtime::Invocation::Startup,
                at: String::new(),
            }),
            ..Snapshot::default()
        };
        let f = findings(&s, "");
        assert_eq!(f[0].code(), Code::GroupsUnavailable);
        assert!(f[0].summary().contains("system message bus"));
    }
}
