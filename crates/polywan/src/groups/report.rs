//! What the State makes of the groups task's snapshot (FR-GRP-1,
//! FR-GRP-2): the status section of FR-API-6, the findings of FR-API-8,
//! the `group_attachment_failed` events and the metrics' numbers.

use std::collections::BTreeMap;

use crate::doc::AttachmentFailure;
use crate::doc::finding::logged;
use crate::doc::{Code, Finding, Object, ObjectKind, Severity, UnattachedReason};
use crate::events::{EventBody, NewEvent};
use crate::model::GroupKey;
use crate::status::{
    AttachedCgroup, CoveredCgroup, GroupStatus, GroupsAvailability, GroupsStatus, LaunchNotFollowable,
    LaunchNotFollowed, ServiceStatus, UnmatchedScope,
};

use super::cgroup::shown;
use super::manager::Link;
use super::runtime::{
    Availability, CoveredView, Failure, LimitCause, NotFollowableReason, NotFollowed, NotFollowedReason,
    ServiceAttachment, Snapshot, WatchLimit,
};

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
                        // A user names a slice of their manager anything (C3,
                        // L1).
                        cgroup: crate::status::text(&a.cgroup),
                        unit: a.unit.clone(),
                        in_place: a.in_place,
                        coverage_unknown: a.coverage_unknown,
                        since: a.since.clone(),
                    })
                    .collect(),
                pending: g.pending.iter().map(|c| crate::status::text(c)).collect(),
                failed: g.failed.iter().map(|c| crate::status::text(c)).collect(),
                covered: g
                    .covered
                    .iter()
                    .map(|c| CoveredCgroup {
                        cgroup: crate::status::text(&c.cgroup),
                        by: c.by.to_string(),
                    })
                    .collect(),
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
        launches_not_followed: s
            .not_followed
            .iter()
            .map(|n| LaunchNotFollowed {
                group: n.group.to_string(),
                uid: n.uid,
                launch: crate::status::text(&n.launch),
                scope: crate::status::text(&n.scope),
                pid: n.pid,
                reason: failure_of(&n.reason),
            })
            .collect(),
        launches_not_followable: s
            .not_followable
            .iter()
            .map(|n| LaunchNotFollowable {
                group: n.group.to_string(),
                launch: crate::status::text(&n.cgroup),
                reason: match n.reason {
                    NotFollowableReason::Unrecorded => "unrecorded",
                    NotFollowableReason::RecordMissing => "record_missing",
                    NotFollowableReason::Bound => "bound",
                },
            })
            .collect(),
        unmatched_scopes: s
            .unmatched
            .iter()
            .map(|u| UnmatchedScope {
                uid: u.uid,
                scope: crate::status::text(&u.scope),
                pid: u.pid,
            })
            .collect(),
    }
}

/// A not-followed reason as `group_attachment_failed`'s reasons.
fn failure_of(r: &NotFollowedReason) -> AttachmentFailure {
    match r {
        NotFollowedReason::Conflict { .. } => AttachmentFailure::GroupConflict,
        NotFollowedReason::Capacity(_) => AttachmentFailure::Capacity,
        NotFollowedReason::Failed(_) => AttachmentFailure::KernelError,
    }
}

/// The unit's name of a control group path (its last component), shown.
fn unit_of(cgroup: &str) -> String {
    shown(cgroup.rsplit('/').next().unwrap_or(cgroup))
}

/// A launcher group's name, as `polywan attach` takes it.
fn launcher_of(key: &GroupKey) -> String {
    key.launcher().map_or_else(|| key.to_string(), str::to_owned)
}

/// The remedy shared by the following findings.
fn attach_remedy(key: &GroupKey, pid: Option<u32>) -> String {
    let pid = pid.map_or_else(|| "PID".to_owned(), |p| p.to_string());
    format!("polywan attach {} --pid {pid}", launcher_of(key))
}

/// What a watch limit means, with its remedy first.
fn limit_text(l: &WatchLimit) -> String {
    let user = l.uid.map(|u| format!(" (user {u})")).unwrap_or_default();
    match &l.cause {
        LimitCause::KernelWatches => format!(
            "raise fs.inotify.max_user_watches (sysctl, and a file in /etc/sysctl.d to keep it): the kernel refused a watch{user}, its limit being shared by every program of root"
        ),
        LimitCause::Descriptors => format!(
            "raise fs.inotify.max_user_instances (sysctl) or PolyWAN's descriptor limit (LimitNOFILE= in polywan.service): a watcher or a directory could not be opened{user}"
        ),
        LimitCause::ManagerQuota => format!(
            "nothing to set: a user manager{user} has more slices of applications than the {} PolyWAN watches per user",
            super::runtime::PER_MANAGER
        ),
        LimitCause::TreeBound => format!(
            "nothing to set: PolyWAN watches at most {} control groups of user managers{user}",
            super::runtime::TREE_BOUND
        ),
        LimitCause::Other(e) => format!("check the kernel log if it lasts: a watch failed{user} ({e})"),
    }
}

/// The words of a `unit` group's policy: its unit's name.
fn unit_name(key: &GroupKey) -> String {
    match key {
        GroupKey::Unit(u) => u.clone(),
        k => k.to_string(),
    }
}

/// `group_covered_by_unit` (FR-GRP-1's precedence) for the `application`
/// or launcher group `key`, whose control groups `covered` a `unit` group
/// covers: the summary and the detail, the remedy first.
fn covered_texts(key: &GroupKey, covered: &[CoveredView]) -> (String, String) {
    let mut units: Vec<String> = covered.iter().map(|c| unit_name(&c.by)).collect();
    units.sort();
    units.dedup();
    let policies = match &units[..] {
        [one] => format!("the policy for {one}"),
        many => format!("the policies for {}", many.join(", ")),
    };
    // Whose programs: the users whose managers hold the control groups.
    let uids: std::collections::BTreeSet<Option<u32>> = covered
        .iter()
        .map(|c| match super::launch::place(&c.cgroup).map(|p| p.manager) {
            Some(super::launch::Manager::User(u)) => Some(u),
            _ => None,
        })
        .collect();
    let whose = match uids.iter().copied().collect::<Vec<_>>()[..] {
        [Some(uid)] => format!("user {uid}'s programs"),
        ref many if many.iter().all(Option::is_some) => format!("the programs of {} users", many.len()),
        _ => "the programs it selects".to_owned(),
    };
    let covers = if units.len() == 1 { "covers" } else { "cover" };
    let summary = format!("group {key} does not apply to {whose}: {policies} {covers} them");
    let (what, more) = match key {
        GroupKey::Application(id) => (
            format!("To let {id} follow its own policy"),
            " PolyWAN attaches the application again by itself once nothing covers it.",
        ),
        _ => (
            format!("To let the programs launched in {} follow its policy", launcher_of(key)),
            " A launch that was attached before is not attached again: launch the program again, or run polywan attach, once nothing covers it.",
        ),
    };
    let detail = format!(
        "{what}, narrow or remove {policies} (a `user` policy placed after this group's does not take programs away from it). Why: a policy on a slice or service applies to everything that runs inside it and takes precedence over application and launcher policies there; polywan status lists the control groups it covers.{more}"
    );
    (summary, detail)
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

pub(crate) fn capitalised(s: &str) -> String {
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
            shown(&format!(
                "Keep the policies of one of the two groups, or move the unit out of the other's slice (Slice= in its unit). {} ({}) is the same as, or inside or around, {} ({}), already attached; a program on a nested control group would mark its sockets before the other's, so PolyWAN keeps the existing attachment and does not make this one.",
                c.cgroup, c.group, c.with_cgroup, c.with
            )),
            since.clone(),
        )));
    }
    for g in s.groups.iter().filter(|g| !g.covered.is_empty()) {
        let (summary, detail) = covered_texts(&g.key, &g.covered);
        v.extend(logged(Finding::new(
            Code::GroupCoveredByUnit,
            Severity::Info,
            Object::group(&g.key.to_string()),
            shown(&summary),
            shown(&detail),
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
            format!("group {} cannot be attached to {}", f.key, shown(&f.cgroup)),
            shown(&format!(
                "PolyWAN retries it with growing intervals up to a minute; check the kernel log if it lasts. The attachment failed: {}",
                f.detail
            )),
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
    if !s.watch_limits.is_empty() {
        let causes: Vec<String> = s.watch_limits.iter().map(limit_text).collect();
        v.extend(logged(Finding::new(
            Code::ScopeWatchLimit,
            Severity::Warning,
            Object::daemon(),
            "applications and moved programs may be put in their groups up to 30 s late: a watch limit is reached"
                .to_owned(),
            format!(
                "{}. Until then PolyWAN looks for the scopes it cannot watch every 30 s, so an application group or a launch's moved program is attached up to 30 s after it starts, and sockets created before are not marked.",
                capitalised(&causes.join("; "))
            ),
            since.clone(),
        )));
    }
    for n in &s.not_followable {
        let unit = unit_of(&n.cgroup);
        let remedy = attach_remedy(&n.group, None);
        let (summary, detail) = match n.reason {
            NotFollowableReason::Unrecorded => (
                format!(
                    "launch {unit} in group {}: its moved programs will not be followed after a restart of PolyWAN",
                    n.group
                ),
                format!(
                    "Nothing to do while PolyWAN runs; free space in /run, or fix the runtime directory, if this lasts. PolyWAN follows this launch's programs now, but could not write the record that keeps following them across a restart ({}); it writes it again at the next change. After a restart, a program of this launch that moves to a scope of its own (as Chromium, Electron, Snap and Flatpak applications do) is attached by hand: {remedy}.",
                    s.record_error.as_deref().unwrap_or("the write failed")
                ),
            ),
            NotFollowableReason::RecordMissing => (
                format!(
                    "launch {unit} in group {}: its moved programs are not followed",
                    n.group
                ),
                format!(
                    "Attach by hand a program of this launch that moves to a scope of its own (as Chromium, Electron, Snap and Flatpak applications do): {remedy}, or launch it again. PolyWAN found this attachment at its start without its record, so it cannot prove which moved programs come from it, and never guesses; the control group itself stays in its group. An attachment made with polywan attach --pid is listed the same way after such a start, although it is never followed."
                ),
            ),
            NotFollowableReason::Bound => (
                format!(
                    "launch {unit} in group {}: its moved programs are not followed, too many launches await following",
                    n.group
                ),
                format!(
                    "Attach by hand a program of this launch that moves to a scope of its own (as Chromium, Electron, Snap and Flatpak applications do): {remedy}. PolyWAN keeps what following needs for {} launches per user and {} in all, and this launch came once they were reached. The launch scope itself stays in its group.",
                    super::runtime::RETAIN_PER_UID,
                    super::runtime::RETAIN
                ),
            ),
        };
        v.extend(logged(Finding::new(
            Code::LaunchNotFollowable,
            Severity::Warning,
            Object::new(ObjectKind::Launch, &unit),
            summary,
            detail,
            since.clone(),
        )));
    }
    // One finding per launch, naming its scopes (F13: a finding is one
    // object, the launch).
    let mut by_launch: BTreeMap<&str, Vec<&NotFollowed>> = BTreeMap::new();
    for n in &s.not_followed {
        by_launch.entry(n.launch.as_str()).or_default().push(n);
    }
    for (launch_path, ns) in by_launch {
        let n = ns[0];
        let launch = unit_of(launch_path);
        let scopes = ns.iter().map(|n| unit_of(&n.scope)).collect::<Vec<_>>().join(", ");
        let pids = ns.iter().map(|n| n.pid.to_string()).collect::<Vec<_>>().join(", ");
        // One sentence per scope, its remedy fitting its cause (F12, Fable
        // N4): a conflict is ended by removing one of the two policies;
        // `attach` would be refused the same way.
        let what = ns
            .iter()
            .map(|n| {
                let scope = unit_of(&n.scope);
                let remedy = attach_remedy(&n.group, Some(n.pid));
                match &n.reason {
                    NotFollowedReason::Conflict { with, with_cgroup } => format!(
                        "For {scope}, keep only one of the two policies, then run polywan reload: PolyWAN then follows it within a minute; it is already in group {with} ({with_cgroup}), which stays (one control group, one group)."
                    ),
                    NotFollowedReason::Capacity(d) => format!(
                        "For {scope}, end some launches, or attach it by hand: run {remedy}; PolyWAN's bound on attachments is reached ({d})."
                    ),
                    NotFollowedReason::Failed(d) => format!(
                        "For {scope}, check the kernel log, or attach it by hand: run {remedy}; the kernel refused the attachment ({d})."
                    ),
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        v.extend(logged(Finding::new(
            Code::LaunchNotFollowed,
            Severity::Warning,
            Object::new(ObjectKind::Launch, &launch),
            format!(
                "a program of launch {launch} moved to {scopes} and is not in group {}: its connections do not follow the group's policies",
                n.group
            ),
            shown(&format!(
                "{what} The program (PID {pids}) moved out of its launch scope to a scope of its own, as Chromium, Electron, Snap and Flatpak applications do; PolyWAN proved it comes from the launch. PolyWAN tries again with growing intervals up to a minute while the launch can still be followed (its launched process lives, or a minute after the launch)."
            )),
            since.clone(),
        )));
    }
    for u in &s.unmatched {
        let scope = unit_of(&u.scope);
        let pid = u.pid.map_or_else(|| "PID".to_owned(), |p| p.to_string());
        v.extend(logged(Finding::new(
            Code::UnmatchedScope,
            Severity::Info,
            Object::scope(u.uid, &scope),
            format!(
                "{scope} of user {} appeared within a minute of a launch of that user, and no launch explains it",
                u.uid
            ),
            format!(
                "If it is a program you launched in a group, attach it: polywan attach NAME --pid {pid}{}. It may also be an unrelated application of the same user. PolyWAN does not attach it, because the program is not proven to come from a launch (its launcher may have exited before it moved); shown for 10 minutes.",
                if u.pid.is_none() { " (a process of the scope)" } else { "" }
            ),
            since.clone(),
        )));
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
    let mut message = format!("group {} cannot be attached to {}", f.key, shown(&f.cgroup));
    if let Some(e) = f.errno {
        message += &format!(" (errno {e})");
    }
    NewEvent::new(
        EventBody::GroupAttachmentFailed {
            cgroup: Some(shown(&f.cgroup)),
            unit: f.unit.clone(),
            reason: Some(f.reason),
            errno: f.errno,
        },
        message,
    )
    .object(Object::group(&f.key.to_string()))
    .code(Code::GroupAttachmentFailed, Vec::new())
}

/// The `launch_not_followed` events of the scopes `new` reports as not
/// followed that `old` did not (FR-EV-1): once per scope while it is
/// reported.
pub fn not_followed_events(old: &Snapshot, new: &Snapshot) -> Vec<NewEvent> {
    let known = |n: &NotFollowed| {
        old.not_followed
            .iter()
            .any(|o| o.scope == n.scope && o.launch == n.launch)
    };
    new.not_followed
        .iter()
        .filter(|n| !known(n))
        .map(|n| {
            NewEvent::new(
                EventBody::LaunchNotFollowed {
                    launcher: Some(launcher_of(&n.group)),
                    uid: Some(n.uid),
                    scope: Some(shown(&n.scope)),
                },
                shown(&format!(
                    "the scope {} of launch {} in group {} is not followed ({}); {}",
                    unit_of(&n.scope),
                    unit_of(&n.launch),
                    n.group,
                    n.reason,
                    match n.reason {
                        NotFollowedReason::Conflict { .. } =>
                            "keep only one of the two policies and reload, PolyWAN then follows it".to_owned(),
                        _ => format!("attach it with {}", attach_remedy(&n.group, Some(n.pid))),
                    }
                )),
            )
            .object(Object::new(ObjectKind::Launch, &unit_of(&n.launch)))
            .code(
                Code::LaunchNotFollowed,
                match n.reason {
                    NotFollowedReason::Conflict { .. } => vec![Code::GroupConflict],
                    _ => Vec::new(),
                },
            )
        })
        .collect()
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
        crate::doc::testing::expect_code(&f, Code::ServiceUnattached);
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
        crate::doc::testing::expect_code(&serde_json::to_value(&m).unwrap(), Code::HandshakeMismatch);
        let r = failed_step(&Failed::ManagerReload("x".into())).unwrap();
        crate::doc::testing::expect_code(&serde_json::to_value(&r).unwrap(), Code::ApplyFailed);
    }

    /// A service attached while running, one whose attachment's time a
    /// crash lost, and a failed attachment (a conflict's is reported as
    /// `group_conflict` only).
    #[test]
    fn as88_in_place_unknown_and_failed_attachments() {
        let key = GroupKey::Unit("a.service".into());
        let service = |unit: &str, attachment| ServiceView {
            unit: unit.into(),
            key: key.clone(),
            terminal: false,
            attachment,
            handshake: None,
        };
        let failure = |reason| crate::groups::runtime::Failure {
            key: key.clone(),
            number: crate::model::Number::new(1).unwrap(),
            unit: Some("a.service".into()),
            cgroup: "/system.slice/a.service".into(),
            reason,
            errno: Some(1),
            detail: "Operation not permitted".into(),
        };
        let s = Snapshot {
            services: vec![
                service("a.service", ServiceAttachment::AttachedInPlace),
                service("b.service", ServiceAttachment::CoverageUnknown),
            ],
            failures: vec![
                failure(crate::doc::AttachmentFailure::KernelError),
                failure(crate::doc::AttachmentFailure::GroupConflict),
            ],
            ..Snapshot::default()
        };
        let f = findings(&s, "2026-11-21T00:00:00Z");
        crate::doc::testing::expect_code(&f, Code::GroupAttachmentFailed);
        crate::doc::testing::expect_code(&f, Code::ServiceAttachedInPlace);
        crate::doc::testing::expect_code(&f, Code::CoverageUnknown);
        assert_eq!(f.len(), 3, "{f:?}");
        assert_eq!(
            f.iter()
                .find(|f| f.code() == Code::ServiceAttachedInPlace)
                .unwrap()
                .severity(),
            Severity::Info
        );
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

    /// FR-GRP-4, FR-GRP-5: the watch limits, the launches not followable
    /// and not followed and the unmatched scopes reach the status, the
    /// findings (one per object) and, for a scope newly not followed, one
    /// event.
    #[test]
    fn fr_grp_5_following_reaches_the_status_findings_and_events() {
        use crate::groups::runtime::{NotFollowable, UnmatchedScope as Unmatched};
        let web = GroupKey::Launcher("web".into());
        let m = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let launch = format!("{m}/polywan-launch-web-1.scope");
        let moved = NotFollowed {
            group: web.clone(),
            uid: 1000,
            launch: launch.clone(),
            scope: format!("{m}/app-chr-42.scope"),
            pid: 42,
            reason: NotFollowedReason::Conflict {
                with: GroupKey::Application("chr".into()),
                with_cgroup: format!("{m}/app-chr-42.scope"),
            },
        };
        let s = Snapshot {
            watch_limits: vec![
                WatchLimit {
                    uid: None,
                    cause: LimitCause::KernelWatches,
                },
                WatchLimit {
                    uid: Some(1000),
                    cause: LimitCause::ManagerQuota,
                },
            ],
            not_followable: vec![
                NotFollowable {
                    group: web.clone(),
                    cgroup: launch.clone(),
                    reason: NotFollowableReason::Unrecorded,
                },
                NotFollowable {
                    group: web.clone(),
                    cgroup: format!("{m}/polywan-launch-web-2.scope"),
                    reason: NotFollowableReason::RecordMissing,
                },
            ],
            not_followed: vec![moved.clone()],
            unmatched: vec![
                Unmatched {
                    uid: 1000,
                    scope: format!("{m}/app-x-7.scope"),
                    pid: Some(7),
                },
                Unmatched {
                    uid: 1000,
                    scope: format!("{m}/snap.a.b-0f0e0d0c-0b0a-0908-0706-050403020100.scope"),
                    pid: None,
                },
            ],
            ..Snapshot::default()
        };
        let f = findings(&s, "");
        let codes: Vec<Code> = f.iter().map(Finding::code).collect();
        assert_eq!(
            codes,
            vec![
                Code::ScopeWatchLimit,
                Code::LaunchNotFollowable,
                Code::LaunchNotFollowable,
                Code::LaunchNotFollowed,
                Code::UnmatchedScope,
                Code::UnmatchedScope
            ]
        );
        let json: Vec<serde_json::Value> = f.iter().map(|x| serde_json::to_value(x).unwrap()).collect();
        assert!(
            json[0]["detail"]
                .as_str()
                .unwrap()
                .starts_with("Raise fs.inotify.max_user_watches")
        );
        assert!(json[0]["detail"].as_str().unwrap().contains("(user 1000)"));
        assert_eq!(json[1]["object"]["kind"], "launch");
        assert_eq!(json[1]["object"]["name"], "polywan-launch-web-1.scope");
        // A conflict's remedy is to keep one policy: `attach` would be
        // refused the same way (F12).
        let d = json[3]["detail"].as_str().unwrap();
        assert!(d.contains("keep only one of the two policies"), "{d}");
        assert!(!d.contains("polywan attach"), "{d}");
        assert_eq!(json[4]["object"]["kind"], "scope");
        assert_eq!(json[4]["severity"], "info");
        assert!(
            json[5]["detail"]
                .as_str()
                .unwrap()
                .contains("--pid PID (a process of the scope)")
        );
        assert!(f.iter().all(|x| x.severity() != Severity::Degraded), "none degrades");

        let st = serde_json::to_value(status(&s)).unwrap();
        assert_eq!(
            st["launches_not_followed"]["entries"][0]["reason"],
            Code::GroupConflict.as_str()
        );
        assert_eq!(st["launches_not_followed"]["entries"][0]["pid"], 42);
        assert_eq!(st["launches_not_followable"]["entries"][1]["reason"], "record_missing");
        assert_eq!(st["unmatched_scopes"]["entries"][0]["pid"], 7);
        assert!(st["unmatched_scopes"]["entries"][1].get("pid").is_none());

        // One event when the scope is first reported, none while it stays.
        let none = Snapshot::default();
        let e = not_followed_events(&none, &s);
        assert_eq!(e.len(), 1);
        assert!(not_followed_events(&s, &s).is_empty());
        let v = serde_json::to_value(&e[0].body).unwrap();
        assert_eq!(v["launcher"], "web");
        assert_eq!(v["uid"], 1000);

        // A slice a user named with control characters is published
        // without them (C3).
        let odd = Snapshot {
            unmatched: vec![Unmatched {
                uid: 1000,
                scope: format!("{m}/x\u{1b}[2J.slice/app-x-7.scope"),
                pid: Some(7),
            }],
            ..Snapshot::default()
        };
        assert!(!status(&odd).unmatched_scopes[0].scope.as_str().contains('\u{1b}'));
        assert!(
            findings(&odd, "")
                .iter()
                .all(|f| !serde_json::to_string(f).unwrap().contains("\\u001b"))
        );
    }
    /// AS-105, FR-GRP-1's precedence: the control groups a `unit` group
    /// covers reach the status under their group, and the findings as
    /// `group_covered_by_unit`: information, the remedy first, that degrades
    /// nothing and is neither a conflict nor a failed attachment.
    #[test]
    fn as105_covered_control_groups_reach_the_status_and_the_findings() {
        use crate::groups::runtime::GroupView;
        let m = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let by = GroupKey::Unit("user.slice".into());
        let view = |key: GroupKey, n: u8, cgroups: &[String]| GroupView {
            key,
            number: crate::model::Number::new(n).unwrap(),
            designates: None,
            attached: Vec::new(),
            pending: Vec::new(),
            failed: Vec::new(),
            covered: cgroups
                .iter()
                .map(|c| CoveredView {
                    cgroup: c.clone(),
                    by: by.clone(),
                })
                .collect(),
        };
        let chromium = GroupKey::Application("org.chromium.Chromium".into());
        let s = Snapshot {
            groups: vec![
                view(by.clone(), 1, &[]),
                view(chromium, 2, &[format!("{m}/app-org.chromium.Chromium-4242.scope")]),
                view(
                    GroupKey::Launcher("direct".into()),
                    3,
                    &[
                        format!("{m}/polywan-direct-0a1b2c3d.scope"),
                        "/user.slice/user-1001.slice/user@1001.service/app.slice/polywan-direct-1.scope".to_owned(),
                    ],
                ),
            ],
            ..Snapshot::default()
        };
        let f = findings(&s, "2026-11-25T00:00:00Z");
        crate::doc::testing::expect_code(&f, Code::GroupCoveredByUnit);
        assert_eq!(
            f.iter().map(Finding::code).collect::<Vec<_>>(),
            [Code::GroupCoveredByUnit, Code::GroupCoveredByUnit],
            "one per covered group, nothing else: {f:?}"
        );
        assert!(f.iter().all(|x| x.severity() == Severity::Info));
        let json: Vec<serde_json::Value> = f.iter().map(|x| serde_json::to_value(x).unwrap()).collect();
        assert_eq!(json[0]["object"]["kind"], "group");
        assert_eq!(json[0]["object"]["name"], "application:org.chromium.Chromium");
        assert_eq!(
            json[0]["summary"],
            "group application:org.chromium.Chromium does not apply to user 1000's programs: the policy for user.slice covers them"
        );
        let detail = json[0]["detail"].as_str().unwrap();
        assert!(
            detail.starts_with(
                "To let org.chromium.Chromium follow its own policy, narrow or remove the policy for user.slice ("
            ),
            "{detail}"
        );
        assert!(
            detail.contains(" Why: a policy on a slice or service applies to everything"),
            "{detail}"
        );
        assert_eq!(
            json[1]["summary"],
            "group launcher:direct does not apply to the programs of 2 users: the policy for user.slice covers them"
        );
        assert!(
            json[1]["detail"]
                .as_str()
                .unwrap()
                .starts_with("To let the programs launched in direct follow its policy, narrow or remove"),
            "{}",
            json[1]["detail"]
        );
        let st = serde_json::to_value(status(&s)).unwrap();
        assert_eq!(st["groups"][0]["covered"]["entries"].as_array().unwrap().len(), 0);
        let covered = &st["groups"][1]["covered"]["entries"][0];
        assert_eq!(covered["by"], "unit:user.slice");
        assert_eq!(covered["cgroup"], format!("{m}/app-org.chromium.Chromium-4242.scope"));
        assert_eq!(st["groups"][2]["covered"]["entries"].as_array().unwrap().len(), 2);
        // A scope of the system manager (root's launch) names no user.
        let system = Snapshot {
            groups: vec![view(
                GroupKey::Launcher("direct".into()),
                3,
                &["/work.slice/polywan-direct-1.scope".to_owned()],
            )],
            ..Snapshot::default()
        };
        assert!(findings(&system, "")[0].summary().contains("the programs it selects"));
    }
}
