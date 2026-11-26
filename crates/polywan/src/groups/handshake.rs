//! The start-up handshake of a registered service (FR-GRP-2, FR-API-3,
//! design note 14 D8 with C6 and the alias rules of SPEC 416df84): the
//! daemon's answer to `POST /v1/attach` in its unit form, and the client,
//! `polywan attach --unit NAME`, that the generated `ExecStartPre=+` runs.
//!
//! The daemon identifies the requesting service by its peer process
//! (`SO_PEERCRED`, kept as its PID and exact start time), never by the
//! argument alone: the argument names the group, by the name the
//! configuration writes; before an `attached` answer, also when an
//! attachment is reused, the peer's control group must be the one the
//! system manager reports now for the unit that name designates, or one
//! below it. Terminality comes from the daemon's own configuration. The
//! answers that need no resolution (a name no policy writes, a service
//! registered on disk but not reloaded, groups unavailable, the manager
//! not answering in time) attach nothing.
//!
//! Its phases: what the configuration and the test say, without the
//! manager; the unit's fresh resolution (F2), waited for within the
//! request's deadline while the manager is not connected (FR-GRP-1); the
//! peer's control group; then the groups task, strictly serial, which
//! checks the conflicts, attaches or reuses, revalidates the peer and
//! acknowledges (C2).

use std::path::Path;
use std::time::Duration;

use tokio::time::Instant;

use super::cgroup::{self, Process};
use super::manager::Unit;
use super::runtime::{GroupSpec, Handle};
use crate::api::Answer;
use crate::doc::answer::LaunchAnswer;
use crate::doc::{ErrorCode, LaunchResult, UnattachedReason};

/// From the request's arrival, the attachment must start within this
/// (C2: the groups task enforces it before the attach step) …
pub const ATTACH_BY: Duration = Duration::from_secs(7);

/// … and the answer come within this, inside the request's 10 s deadline
/// (FR-API-4), the response write's margin left.
pub const ANSWER_BY: Duration = Duration::from_secs(9);

/// How often a resolution is tried again while the manager is not
/// connected.
const RESOLVE_RETRY: Duration = Duration::from_millis(250);

/// The daemon's answer (FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Attached,
    /// A launch attached whose record could not be written (FR-GRP-5,
    /// FR-API-3: `record_written: false`): its following does not survive
    /// a restart of the daemon.
    AttachedUnrecorded,
    Unattached(UnattachedReason),
    /// The reason's code and a message (`internal` is a failure, not a
    /// refusal: its status is 500).
    Refused(ErrorCode, String),
}

impl Outcome {
    /// The HTTP answer: 200 with `attached` or `unattached` and its reason,
    /// 409 with the error body for a refusal.
    pub fn answer(&self) -> Answer {
        match self {
            Outcome::Attached | Outcome::AttachedUnrecorded => Answer::json(
                hyper::StatusCode::OK,
                &LaunchAnswer {
                    result: LaunchResult::Attached,
                    reason: None,
                    record_written: (*self == Outcome::AttachedUnrecorded).then_some(false),
                },
            ),
            Outcome::Unattached(r) => Answer::json(
                hyper::StatusCode::OK,
                &LaunchAnswer {
                    result: LaunchResult::Unattached,
                    reason: Some(*r),
                    record_written: None,
                },
            ),
            Outcome::Refused(code, message) => Answer::error(*code, message.clone()),
        }
    }

    /// Whether `attach` lets the service start after it.
    pub fn starts(&self, fail_closed: bool) -> bool {
        match self {
            Outcome::Attached | Outcome::AttachedUnrecorded => true,
            Outcome::Unattached(_) => !fail_closed,
            Outcome::Refused(..) => false,
        }
    }
}

/// What the groups task receives once the daemon resolved the unit and
/// checked the peer.
#[derive(Clone, Debug)]
pub struct Request {
    /// The name as the configuration writes it (the group's key).
    pub name: String,
    /// The unit as the manager resolved it for this request.
    pub unit: Unit,
    /// Its control group (`unit.control_group`).
    pub cgroup: String,
    pub peer: Process,
    /// The attachment must not start after this (C2).
    pub attach_by: Instant,
}

/// Groups are unavailable for `g` (FR-GRP-1, FR-GRP-2, FR-GRP-3): a
/// terminal group's service or program may not run (`what` says so), the
/// others run unattached.
pub fn unavailable(g: &GroupSpec, why: &str, what: &str) -> Outcome {
    if g.terminal {
        Outcome::Refused(
            ErrorCode::GroupsUnavailable,
            format!(
                "groups are unavailable ({why}), and a policy of {} is terminal, so {what}",
                g.key
            ),
        )
    } else {
        Outcome::Unattached(UnattachedReason::GroupsUnavailable)
    }
}

/// A terminal `unit` group's consequence, for [`unavailable`].
pub const SERVICE_MAY_NOT_START: &str = "the service may not start without it";

/// The system manager did not resolve the unit in time (FR-GRP-1).
pub fn unreachable(g: &GroupSpec) -> Outcome {
    if g.terminal {
        Outcome::Refused(
            ErrorCode::ManagerUnreachable,
            format!(
                "PolyWAN could not ask the system manager for the service's control group in time, and a policy of {} is terminal; check that D-Bus runs (systemctl status dbus), then start the service again",
                g.key
            ),
        )
    } else {
        Outcome::Unattached(UnattachedReason::ManagerUnreachable)
    }
}

/// More than one group names the service (FR-GRP-1): never attached.
pub fn conflict(g: &GroupSpec, others: &[&GroupSpec]) -> Outcome {
    let names: Vec<String> = others.iter().map(|o| o.key.to_string()).collect();
    if g.terminal || others.iter().any(|o| o.terminal) {
        Outcome::Refused(
            ErrorCode::GroupConflict,
            format!(
                "{} and {} designate the same service, and one of their policies is terminal; keep one name in the configuration (the unit's own name is the safer one)",
                g.key,
                names.join(", ")
            ),
        )
    } else {
        Outcome::Unattached(UnattachedReason::GroupConflict)
    }
}

/// Whether the configuration at the default path, as the generator reads
/// it (FR-GRP-2: the file's own trust, and a file that is TOML but not
/// valid read for its registrations), has a `unit` policy writing `name`
/// (C6): a service registered on disk but not reloaded.
pub fn registered_on_disk(name: &str) -> bool {
    let path = super::generator::config_path();
    super::generator::read(&path).is_ok_and(|r| r.expected.contains_key(name))
}

/// The daemon's answer to a handshake that arrived at `received` from the
/// peer process `peer` (FR-GRP-2).
pub async fn answer(
    groups: Option<&Handle>,
    name: String,
    fail_closed: bool,
    peer: Option<Process>,
    received: Instant,
) -> Outcome {
    let Some(groups) = groups else {
        return Outcome::Refused(ErrorCode::Internal, "the groups task is not running".into());
    };
    let (outcome, from_unit, incarnation) = decide(groups, &name, peer, received).await;
    // The status names a service kept from starting (FR-GRP-2): only from
    // an answer to a process of that service, so that another process
    // naming it changes nothing.
    if from_unit {
        groups.noted(&name, &outcome, fail_closed, incarnation);
    }
    outcome
}

/// Whether a control group is, by its path, in the one systemd gives the
/// unit `name`: the first component below the slices is the unit's (a
/// process below it, `.control` or a delegated subtree, included). The
/// answers given without a resolution have only this to tell the service's
/// own handshake from another process naming it; a user manager's unit of
/// the same name sits below `user@UID.service` and does not match.
fn named_by(cgroup: &str, name: &str) -> bool {
    cgroup::components(cgroup).is_some_and(|c| c.into_iter().find(|x| !x.ends_with(".slice")) == Some(name))
}

pub(super) async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Option<R> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// The answer, whether it answers a process of the unit itself, and the
/// control group ID of the start it answered when resolved.
async fn decide(groups: &Handle, name: &str, peer: Option<Process>, received: Instant) -> (Outcome, bool, Option<u64>) {
    let attach_by = received + ATTACH_BY;
    let Some(peer) = peer else {
        return (
            Outcome::Refused(
                ErrorCode::PeerMismatch,
                "the requesting process is unknown or ended: the handshake must come through the control socket".into(),
            ),
            false,
            None,
        );
    };
    let view = groups.view();
    let Some(g) = view.setup.groups.iter().find(|g| g.unit() == Some(name)).cloned() else {
        let n = name.to_owned();
        let o = if blocking(move || registered_on_disk(&n)).await.unwrap_or(false) {
            Outcome::Unattached(UnattachedReason::NotReloaded)
        } else {
            Outcome::Refused(
                ErrorCode::NotRegistered,
                format!(
                    "no policy of the running configuration writes unit = \"{name}\" (an alias and the unit's own name are different names)"
                ),
            )
        };
        return (o, false, None);
    };
    if !g.is_service() {
        return (
            Outcome::Refused(
                ErrorCode::NotRegistered,
                format!("{name} is not a service: a slice has no handshake"),
            ),
            false,
            None,
        );
    }
    let n = name.to_owned();
    let unresolved = |o: Outcome| async move {
        let mine = blocking(move || peer.cgroup().is_some_and(|c| named_by(&c, &n)))
            .await
            .unwrap_or(false);
        (o, mine, None)
    };
    if !view.setup.usable(&g) {
        return unresolved(unavailable(&g, &view.setup.unavailable_text(), SERVICE_MAY_NOT_START)).await;
    }
    let Some(manager) = view.manager else {
        return unresolved(unreachable(&g)).await;
    };
    // F2: resolved afresh; while not connected, tried again within the
    // request's deadline (FR-GRP-1).
    let unit = loop {
        let left = attach_by.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, manager.resolve(name.to_owned())).await {
            Ok(Ok(u)) => break u,
            _ if Instant::now() + RESOLVE_RETRY < attach_by => tokio::time::sleep(RESOLVE_RETRY).await,
            _ => {
                // Logged now: the manager's own line for this resolution
                // may come later, or never if the daemon stops first.
                tracing::warn!(
                    "{name}'s handshake: the system manager did not give the service's control group within {} s, so it is answered manager_unreachable",
                    ATTACH_BY.as_secs()
                );
                return unresolved(unreachable(&g)).await;
            }
        }
    };
    let Some(cg) = unit.control_group.clone() else {
        return (
            Outcome::Refused(
                ErrorCode::PeerMismatch,
                format!(
                    "the system manager reports no control group for {name} ({}), so the requesting process is not in it",
                    unit.active_state
                ),
            ),
            false,
            None,
        );
    };
    let Some(Some(peer_cg)) = blocking(move || peer.cgroup()).await else {
        return (
            Outcome::Refused(ErrorCode::TargetChanged, "the requesting process ended".into()),
            false,
            None,
        );
    };
    if !cgroup::at_or_below(&peer_cg, &cg) {
        return (
            Outcome::Refused(
                ErrorCode::PeerMismatch,
                format!("the requesting process is in {peer_cg}, not in {name}'s control group {cg}"),
            ),
            false,
            None,
        );
    }
    let incarnation = Some(unit.control_group_id);
    let request = Request {
        name: name.to_owned(),
        unit,
        cgroup: cg,
        peer,
        attach_by,
    };
    let o = match tokio::time::timeout_at(received + ANSWER_BY, groups.handshake(request)).await {
        Ok(Some(o)) => o,
        Ok(None) => Outcome::Refused(ErrorCode::Internal, "the groups task ended".into()),
        Err(_) => Outcome::Refused(
            ErrorCode::AttachmentFailed,
            "the attachment's outcome is not known within the request's deadline; PolyWAN completes it and reconciles it like any other: start the service again".into(),
        ),
    };
    (o, true, incarnation)
}

// The client: `polywan attach --unit NAME` (FR-GRP-2, FR-API-3).

/// How long `attach` retries while `polywan.service` is starting or the
/// system manager cannot be asked (FR-GRP-2).
pub const RETRY_FOR: Duration = Duration::from_secs(30);

/// Between two tries.
pub const RETRY_EVERY: Duration = Duration::from_millis(250);

/// Each request's own bound: the daemon answers within [`ANSWER_BY`].
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);

/// What `attach` makes of a daemon's response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    Outcome(Outcome),
    /// 503 `busy`: the daemon cannot take it now; tried again.
    Busy(String),
    /// Anything else: never lets the service start (FR-API-3).
    Uninterpretable(String),
}

/// The refusal reasons of FR-API-3 (409).
const REFUSALS: &[ErrorCode] = &[
    ErrorCode::GroupsUnavailable,
    ErrorCode::GroupConflict,
    ErrorCode::UnknownLauncher,
    ErrorCode::NotRegistered,
    ErrorCode::PeerMismatch,
    ErrorCode::InvalidScope,
    ErrorCode::CoveredByUnit,
    ErrorCode::SystemService,
    ErrorCode::NotPermitted,
    ErrorCode::NoUserManager,
    ErrorCode::ManagerUnreachable,
    ErrorCode::TargetChanged,
    ErrorCode::AttachmentFailed,
];

/// Reads a response of `POST /v1/attach`; an unknown value is never
/// tolerated here (FR-API-3, FR-API-5).
pub fn read(status: hyper::StatusCode, body: &serde_json::Value) -> Reading {
    let message = body["error"]["message"].as_str().unwrap_or("").to_owned();
    let code = body["error"]["code"].as_str().unwrap_or("");
    match status.as_u16() {
        200 => match (body["result"].as_str(), body["reason"].as_str()) {
            (Some("attached"), None) if body["record_written"] == serde_json::Value::Bool(false) => {
                Reading::Outcome(Outcome::AttachedUnrecorded)
            }
            (Some("attached"), None) => Reading::Outcome(Outcome::Attached),
            (Some("unattached"), Some(r)) => match UnattachedReason::ALL.iter().find(|x| x.as_str() == r) {
                Some(r) => Reading::Outcome(Outcome::Unattached(*r)),
                None => Reading::Uninterpretable(format!("an unknown reason {r:?}")),
            },
            _ => Reading::Uninterpretable(format!("an unexpected answer {body}")),
        },
        409 => match REFUSALS.iter().find(|c| c.as_str() == code) {
            Some(c) => Reading::Outcome(Outcome::Refused(*c, message)),
            None => Reading::Uninterpretable(format!("an unknown refusal {code:?}: {message}")),
        },
        503 if code == "busy" => Reading::Busy(message),
        s => Reading::Uninterpretable(format!("status {s}: {code} {message}")),
    }
}

/// What the system manager says of `polywan.service` while the daemon
/// does not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonState {
    /// Starting, restarting, or running without answering yet: retry.
    Pending,
    /// Stopped or failed with no start pending, not loaded or masked:
    /// decide at once (FR-GRP-2).
    Down,
}

/// [`DaemonState`] from the unit's `LoadState`, `ActiveState` and whether
/// a job is pending.
pub fn daemon_state(load: &str, active: &str, job: bool) -> DaemonState {
    if matches!(load, "not-found" | "masked") || (matches!(active, "inactive" | "failed") && !job) {
        DaemonState::Down
    } else {
        DaemonState::Pending
    }
}

/// The text of an unattached answer's reason, for the service's journal.
pub fn reason_text(r: UnattachedReason) -> &'static str {
    match r {
        UnattachedReason::GroupsUnavailable => "groups are unavailable on this system (polywan status says why)",
        UnattachedReason::NotReloaded => {
            "the running PolyWAN does not have this service's policy yet: run polywan reload, then restart the service"
        }
        UnattachedReason::GroupConflict => {
            "two configured names designate this service: keep one in the configuration (polywan status names both)"
        }
        UnattachedReason::ManagerUnreachable => {
            "PolyWAN could not ask the system manager for the service's control group in time: check that D-Bus runs (systemctl status dbus)"
        }
    }
}

/// `polywan attach --unit NAME [--fail-closed]`: `Ok(true)` lets the
/// service start, `Ok(false)` stops it (the reason already printed).
pub async fn client(socket: &Path, unit: &str, fail_closed: bool, json: bool) -> bool {
    attach(socket, unit, fail_closed, json, RETRY_FOR).await
}

/// [`client`], retrying for `retry_for`.
async fn attach(socket: &Path, unit: &str, fail_closed: bool, json: bool, retry_for: Duration) -> bool {
    let body = serde_json::json!({"unit": unit, "fail_closed": fail_closed}).to_string();
    let start = Instant::now();
    // With `json`, one object: the last response received, after the
    // retries (A1).
    let mut last: Option<crate::cli::Response> = None;
    // A terminal group's `manager_unreachable` refusal, asked again while
    // the 30 s last (FR-GRP-2): only a later answer of the daemon replaces
    // it, never a busy or unreachable daemon, which would otherwise let the
    // service start without `--fail-closed`.
    let mut held: Option<Outcome> = None;
    let print = |last: &Option<crate::cli::Response>| {
        if json && let Some(r) = last {
            r.print();
        }
    };
    let why = loop {
        // After a held refusal, no attempt starts once the window has
        // passed: the refusal stands.
        if held.is_some() && start.elapsed() >= retry_for {
            break String::new();
        }
        let r = crate::cli::call(
            socket,
            hyper::Method::POST,
            "/v1/attach",
            Some(body.clone()),
            REQUEST_TIMEOUT,
            false,
        )
        .await;
        let error = match r {
            Ok(r) => {
                let reading = read(r.status, &r.value);
                match reading {
                    Reading::Outcome(o @ Outcome::Refused(ErrorCode::ManagerUnreachable, _))
                        if start.elapsed() < retry_for =>
                    {
                        tracing::debug!("refused manager_unreachable: asking again");
                        last = Some(r);
                        held = Some(o);
                        tokio::time::sleep(RETRY_EVERY).await;
                        continue;
                    }
                    Reading::Outcome(o) => {
                        last = Some(r);
                        print(&last);
                        return report(unit, &o, fail_closed);
                    }
                    Reading::Busy(m) if start.elapsed() < retry_for => {
                        tracing::debug!("busy: {m}");
                        if held.is_none() {
                            last = Some(r);
                        }
                        tokio::time::sleep(RETRY_EVERY).await;
                        continue;
                    }
                    // Still busy at the end: as an unreachable daemon.
                    Reading::Busy(m) => {
                        if held.is_none() {
                            last = Some(r);
                        }
                        break format!("PolyWAN stayed busy for {} s ({m})", retry_for.as_secs());
                    }
                    Reading::Uninterpretable(m) => {
                        last = Some(r);
                        print(&last);
                        eprintln!(
                            "polywan attach: {unit} does not start: PolyWAN's answer cannot be read ({m}); check that the installed polywan binary is the running daemon's release"
                        );
                        return false;
                    }
                }
            }
            Err(e) => e.to_string(),
        };
        // The daemon does not answer: decided at once when the system
        // manager reports it down, retried while it starts or while the
        // manager cannot be asked, up to 30 s.
        let state = super::manager::daemon_unit_state().await;
        if let Ok((load, active, job)) = &state
            && daemon_state(load, active, *job) == DaemonState::Down
        {
            break format!("polywan.service is {}", if load == "loaded" { active } else { load });
        }
        if start.elapsed() >= retry_for {
            break match state {
                Ok(_) => format!(
                    "no answer on {} within {} s ({error})",
                    socket.display(),
                    retry_for.as_secs()
                ),
                Err(m) => format!(
                    "no answer on {} within {} s ({error}), and the system manager could not be asked ({m})",
                    socket.display(),
                    retry_for.as_secs()
                ),
            };
        }
        tokio::time::sleep(RETRY_EVERY).await;
    };
    print(&last);
    if let Some(o) = held {
        return report(unit, &o, fail_closed);
    }
    if fail_closed {
        eprintln!(
            "polywan attach: {unit} does not start: start PolyWAN first (systemctl start polywan), then this service. Why: PolyWAN is unreachable ({why}), and --fail-closed lets the service start only in its group"
        );
        false
    } else {
        eprintln!(
            "polywan attach: warning: {unit} starts without its group, so its connections do not follow its PolyWAN policies until it is restarted with PolyWAN running. Why: PolyWAN is unreachable ({why})"
        );
        true
    }
}

fn report(unit: &str, o: &Outcome, fail_closed: bool) -> bool {
    match o {
        Outcome::Attached | Outcome::AttachedUnrecorded => {}
        Outcome::Unattached(r) if fail_closed => eprintln!(
            "polywan attach: {unit} does not start: PolyWAN answered that it starts without its group, and --fail-closed lets it start only in its group. Why: {}",
            reason_text(*r)
        ),
        Outcome::Unattached(r) => eprintln!(
            "polywan attach: warning: {unit} starts without its group, so its connections do not follow its PolyWAN policies. Why: {}",
            reason_text(*r)
        ),
        Outcome::Refused(code, m) => eprintln!("polywan attach: {unit} may not start ({}): {m}", code.as_str()),
    }
    o.starts(fail_closed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GroupKey;
    use crate::model::Number;
    use serde_json::json;

    fn group(terminal: bool) -> GroupSpec {
        GroupSpec {
            key: GroupKey::Unit("a.service".into()),
            number: Number::new(1).unwrap(),
            terminal,
        }
    }

    #[test]
    fn fr_grp_2_terminal_groups_are_never_answered_unattached() {
        assert!(matches!(
            unavailable(&group(true), "x", SERVICE_MAY_NOT_START),
            Outcome::Refused(ErrorCode::GroupsUnavailable, _)
        ));
        assert_eq!(
            unavailable(&group(false), "x", SERVICE_MAY_NOT_START),
            Outcome::Unattached(UnattachedReason::GroupsUnavailable)
        );
        assert!(matches!(
            unreachable(&group(true)),
            Outcome::Refused(ErrorCode::ManagerUnreachable, _)
        ));
        assert_eq!(
            unreachable(&group(false)),
            Outcome::Unattached(UnattachedReason::ManagerUnreachable)
        );
        // Two names of one service: refused when either is terminal.
        let other = |terminal| GroupSpec {
            key: GroupKey::Unit("alias.service".into()),
            number: Number::new(2).unwrap(),
            terminal,
        };
        assert_eq!(
            conflict(&group(false), &[&other(false)]),
            Outcome::Unattached(UnattachedReason::GroupConflict)
        );
        assert!(matches!(
            conflict(&group(false), &[&other(true)]),
            Outcome::Refused(ErrorCode::GroupConflict, m) if m.contains("unit:alias.service")
        ));
    }

    /// Every 409 code is a refusal the client reads back, except those of
    /// the commands that are not launch or attach (Mythos L15: the client
    /// printed covered_by_unit as an unknown refusal).
    #[test]
    fn every_conflict_code_of_launch_and_attach_reads_as_a_refusal() {
        let others = [
            ErrorCode::LastCandidate,
            ErrorCode::UplinkDrained,
            ErrorCode::WindowOpen,
            ErrorCode::KillSwitchExternal,
            ErrorCode::InUse,
            ErrorCode::UdpRecoveryOff,
            ErrorCode::LabelsMissing,
        ];
        for code in ErrorCode::ALL.iter().copied() {
            if crate::api::status_of(code) != hyper::StatusCode::CONFLICT || others.contains(&code) {
                continue;
            }
            let body = json!({"error": {"code": code.as_str(), "message": "m"}});
            assert!(
                matches!(read(hyper::StatusCode::CONFLICT, &body), Reading::Outcome(Outcome::Refused(c, _)) if c == code),
                "{code:?}"
            );
        }
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        // The answers target's selector: 1 (200), 4 (409), 10 (503).
        for (name, selector, o) in [
            ("attached", 1, Outcome::Attached),
            ("unattached", 1, Outcome::Unattached(UnattachedReason::NotReloaded)),
            ("refused", 4, Outcome::Refused(ErrorCode::PeerMismatch, "m".into())),
        ] {
            crate::fuzzing::seed(
                "answers",
                &format!("handshake-{name}"),
                Some(selector),
                &o.answer().body,
            );
        }
        crate::fuzzing::seed(
            "answers",
            "handshake-busy",
            Some(10),
            br#"{"error": {"code": "busy", "message": "m"}}"#,
        );
    }

    #[test]
    fn fr_api_3_answers_round_trip_and_unknown_values_stop_the_service() {
        let ok = hyper::StatusCode::OK;
        for o in [
            Outcome::Attached,
            Outcome::Unattached(UnattachedReason::NotReloaded),
            Outcome::Refused(ErrorCode::PeerMismatch, "m".into()),
        ] {
            let a = o.answer();
            let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
            assert_eq!(read(a.code, &v), Reading::Outcome(o));
        }
        assert!(matches!(
            read(ok, &json!({"result": "unattached", "reason": "new_reason"})),
            Reading::Uninterpretable(_)
        ));
        assert!(matches!(
            read(ok, &json!({"result": "maybe"})),
            Reading::Uninterpretable(_)
        ));
        assert!(matches!(
            read(ok, &json!({"result": "attached", "reason": "x"})),
            Reading::Uninterpretable(_)
        ));
        assert!(matches!(
            read(
                hyper::StatusCode::CONFLICT,
                &json!({"error": {"code": "in_use", "message": ""}})
            ),
            Reading::Uninterpretable(_)
        ));
        assert!(matches!(
            read(
                hyper::StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": {"code": "busy", "message": "m"}})
            ),
            Reading::Busy(_)
        ));
        assert!(matches!(
            read(
                hyper::StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": {"code": "internal", "message": "m"}})
            ),
            Reading::Uninterpretable(_)
        ));
        // `--fail-closed` starts only attached services.
        assert!(Outcome::Attached.starts(true));
        assert!(!Outcome::Unattached(UnattachedReason::GroupConflict).starts(true));
        assert!(Outcome::Unattached(UnattachedReason::GroupConflict).starts(false));
        assert!(!Outcome::Refused(ErrorCode::NotRegistered, String::new()).starts(false));
    }

    #[test]
    fn a_control_groups_path_names_its_unit() {
        assert!(named_by("/system.slice/a.service", "a.service"));
        assert!(named_by("/system.slice/a.service/.control", "a.service"));
        assert!(!named_by("/system.slice/b.service", "a.service"));
        assert!(!named_by("/system.slice/xa.service", "a.service"));
        assert!(named_by("/system.slice/a.service/payload/x", "a.service"));
        assert!(!named_by(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/a.service",
            "a.service"
        ));
    }

    #[test]
    fn fr_grp_2_the_client_decides_at_once_only_for_a_daemon_down() {
        assert_eq!(daemon_state("loaded", "inactive", false), DaemonState::Down);
        assert_eq!(daemon_state("loaded", "failed", false), DaemonState::Down);
        assert_eq!(daemon_state("masked", "inactive", false), DaemonState::Down);
        assert_eq!(daemon_state("not-found", "inactive", true), DaemonState::Down);
        // A start pending, starting, restarting or running: retried.
        assert_eq!(daemon_state("loaded", "inactive", true), DaemonState::Pending);
        assert_eq!(daemon_state("loaded", "failed", true), DaemonState::Pending);
        assert_eq!(daemon_state("loaded", "activating", false), DaemonState::Pending);
        assert_eq!(daemon_state("loaded", "deactivating", true), DaemonState::Pending);
        assert_eq!(daemon_state("loaded", "active", false), DaemonState::Pending);
    }

    /// A daemon that answers `POST /v1/attach` with `answers` in turn, one
    /// connection each, the last one repeated; returns its socket and the
    /// count of requests.
    fn daemon(
        name: &str,
        answers: Vec<(u16, serde_json::Value)>,
    ) -> (std::path::PathBuf, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = std::env::temp_dir().join(format!("polywan-attach-{}-{name}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&count);
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let (status, body) = answers[n.min(answers.len() - 1)].clone();
                // The request: its head and its short body.
                let mut buf = vec![0u8; 4096];
                let _ = c.read(&mut buf).await;
                let body = body.to_string();
                let reason = match status {
                    200 => "OK",
                    409 => "Conflict",
                    _ => "Service Unavailable",
                };
                let head = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all((head + &body).as_bytes()).await;
                let _ = c.shutdown().await;
            }
        });
        (socket, count)
    }

    fn refused(code: &str) -> (u16, serde_json::Value) {
        (409, json!({"error": {"code": code, "message": "m"}}))
    }

    /// FR-GRP-2 (owner, 2026-11-20): a terminal group's `manager_unreachable`
    /// refusal is asked again within the window, and a later answer
    /// decides; a busy daemon at the window's end never turns it into a
    /// start without the group, even without `--fail-closed`; other answers,
    /// a falling-through group's `manager_unreachable` included, decide at
    /// once.
    #[tokio::test]
    async fn fr_grp_2_a_terminal_manager_unreachable_is_asked_again() {
        use std::sync::atomic::Ordering;
        let attached = (200, json!({"result": "attached"}));
        let window = Duration::from_millis(1500);

        let (s, n) = daemon(
            "recovers",
            vec![
                refused("manager_unreachable"),
                refused("manager_unreachable"),
                attached.clone(),
            ],
        );
        assert!(
            attach(&s, "a.service", true, false, window).await,
            "attached after two refusals"
        );
        assert_eq!(n.load(Ordering::SeqCst), 3);

        let busy = (503, json!({"error": {"code": "busy", "message": "m"}}));
        let (s, n) = daemon("busy", vec![refused("manager_unreachable"), busy]);
        assert!(
            !attach(&s, "a.service", false, false, window).await,
            "the refusal holds over a busy daemon, without --fail-closed"
        );
        assert!(n.load(Ordering::SeqCst) > 2, "asked again while busy");

        let (s, n) = daemon("exhausted", vec![refused("manager_unreachable")]);
        assert!(!attach(&s, "a.service", false, false, window).await);
        assert!(n.load(Ordering::SeqCst) > 2, "asked again until the window ended");

        let (s, n) = daemon(
            "final",
            vec![refused("manager_unreachable"), refused("peer_mismatch"), attached],
        );
        assert!(
            !attach(&s, "a.service", false, false, window).await,
            "a later refusal decides"
        );
        assert_eq!(n.load(Ordering::SeqCst), 2);

        let unattached = (200, json!({"result": "unattached", "reason": "manager_unreachable"}));
        let (s, n) = daemon("falls-through", vec![unattached]);
        assert!(
            attach(&s, "a.service", false, false, window).await,
            "starts unattached at once"
        );
        assert_eq!(n.load(Ordering::SeqCst), 1);
        for name in ["recovers", "busy", "exhausted", "final", "falls-through"] {
            let _ = std::fs::remove_file(
                std::env::temp_dir().join(format!("polywan-attach-{}-{name}.sock", std::process::id())),
            );
        }
    }
}
