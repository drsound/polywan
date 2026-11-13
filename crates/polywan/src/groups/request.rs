//! The daemon's answer to a launch (FR-GRP-3, FR-API-3, design note 15 D3,
//! D4): `POST /v1/launch {"launcher": NAME}`, for the caller's own launch
//! scope, and `POST /v1/attach {"launcher": NAME, "pid": PID}`, for a
//! running process's control group.
//!
//! The caller is the control socket's peer, its PID, exact start time and
//! uid taken when it connected (`SO_PEERCRED`); without them nothing is
//! attached (F5). Its phases: what the configuration and the test say; the
//! control group of the caller (a launch) or of the target process
//! (`--pid`, identified by PID and start time, its real uid read with it),
//! checked against the boundary rules of [`super::launch`] and opened, so
//! that the groups task attaches the incarnation that was checked (C3);
//! then the groups task, strictly serial, which checks the conflicts,
//! attaches or reuses, revalidates the requester and acknowledges.
//!
//! A residual, documented: the peer's PID is read after `SO_PEERCRED`, so a
//! peer gone before the accept can have its PID reused by another process
//! (SO_PEERPIDFD needs Linux 6.5); a non-root caller's uid then still
//! bounds what can be attached to its own user manager's scopes.

use tokio::time::Instant;

use super::cgroup::{self, OpenError, Opened, Peer, Process};
use super::handshake::{ANSWER_BY, ATTACH_BY, Outcome};
use super::launch::{Caller, launch_scope, pid_target, user_manager_exists};
use super::runtime::{GroupSpec, Handle};
use crate::doc::{ErrorCode, UnattachedReason};
use crate::model::GroupKey;

/// What the groups task receives once the request's control group passed
/// the boundary rules and was opened.
#[derive(Debug)]
pub struct Request {
    /// The launcher group's name.
    pub name: String,
    /// `attach NAME --pid`: the process ran before the attachment, whose
    /// older sockets stay unmarked ("attached in place").
    pub pid: bool,
    /// The caller (a launch) or the target process (`--pid`).
    pub target: Process,
    /// The target's real uid when the request read it (`--pid`).
    pub uid: u32,
    /// The control group, opened (C3).
    pub opened: Opened,
    /// The attachment must not start after this (C2).
    pub attach_by: Instant,
}

/// Groups are unavailable for the launcher group `g` (FR-GRP-3): a
/// terminal group's program may not run, the others run unattached.
pub fn unavailable(g: &GroupSpec, why: &str, pid: bool) -> Outcome {
    if g.terminal {
        let what = if pid {
            "the process cannot be attached"
        } else {
            "the program may not run without it"
        };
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

/// Whether `/proc` is mounted with `hidepid`, which hides other users'
/// processes from PolyWAN (it runs without the ptrace capability).
fn proc_hidden() -> bool {
    std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|t| {
        t.lines().any(|l| {
            let mut f = l.split(' ');
            f.nth(4) == Some("/proc") && l.split(" - ").nth(1).is_some_and(|s| s.contains("hidepid="))
        })
    })
}

const HIDDEN: &str = "/proc is mounted with hidepid, which hides your processes from PolyWAN: mount /proc with gid=0 added to its options, or without hidepid";

async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Option<R> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// The daemon's answer to a launch (`pid` `None`) or to `attach NAME --pid
/// PID` from the peer `peer`, which arrived at `received`.
pub async fn answer(
    groups: Option<&Handle>,
    name: String,
    pid: Option<u32>,
    peer: Option<Peer>,
    received: Instant,
) -> Outcome {
    let Some(groups) = groups else {
        return Outcome::Refused(ErrorCode::Internal, "the groups task is not running".into());
    };
    let Some(peer) = peer else {
        let m = if blocking(proc_hidden).await.unwrap_or(false) {
            HIDDEN.to_owned()
        } else {
            "PolyWAN cannot identify the requesting process: ask through the control socket, from a process that runs on this system".to_owned()
        };
        return Outcome::Refused(ErrorCode::NotPermitted, m);
    };
    let view = groups.view();
    let key = GroupKey::Launcher(name.clone());
    let Some(g) = view.setup.groups.iter().find(|g| g.key == key).cloned() else {
        return Outcome::Refused(
            ErrorCode::UnknownLauncher,
            format!(
                "add a local policy with launcher = \"{name}\", or name a launcher group the configuration has: no policy names {name}"
            ),
        );
    };
    if !view.setup.usable(&g) {
        return unavailable(&g, &view.setup.unavailable_text(), pid.is_some());
    }
    let checked = blocking(move || target(peer, pid)).await;
    let (target, uid, opened) = match checked {
        Some(Ok(t)) => t,
        Some(Err((code, m))) => return Outcome::Refused(code, m),
        None => return Outcome::Refused(ErrorCode::Internal, "the request's check did not complete".into()),
    };
    let request = Request {
        name,
        pid: pid.is_some(),
        target,
        uid,
        opened,
        attach_by: received + ATTACH_BY,
    };
    match tokio::time::timeout_at(received + ANSWER_BY, groups.launch(request)).await {
        Ok(Some(o)) => o,
        Ok(None) => Outcome::Refused(ErrorCode::Internal, "the groups task ended".into()),
        Err(_) => Outcome::Refused(
            ErrorCode::AttachmentFailed,
            "the attachment's outcome is not known within the request's deadline; PolyWAN completes it and reconciles it like any other: try again".into(),
        ),
    }
}

/// The request's process, its uid and its control group, checked and
/// opened (blocking: it reads `/proc` and the hierarchy).
fn target(peer: Peer, pid: Option<u32>) -> Result<(Process, u32, Opened), (ErrorCode, String)> {
    let own = Process::current().and_then(|p| p.cgroup());
    let caller = Caller::of(peer.uid);
    let (process, uid, path) = match pid {
        None => {
            let p = peer.process;
            let Some(path) = p.cgroup() else {
                return Err((
                    ErrorCode::TargetChanged,
                    "the launcher ended before PolyWAN could read its control group".into(),
                ));
            };
            launch_scope(caller, &path, own.as_deref(), &user_manager_exists)?;
            (p, peer.uid, path)
        }
        Some(pid) => {
            let gone = || {
                let m = if proc_hidden() {
                    HIDDEN.to_owned()
                } else {
                    format!("check the process ID: no process {pid} runs now")
                };
                (ErrorCode::TargetChanged, m)
            };
            let p = Process::read(pid).ok_or_else(gone)?;
            let uid = p.uid().ok_or_else(gone)?;
            let path = p.cgroup().ok_or_else(gone)?;
            pid_target(caller, uid, &path, own.as_deref(), &user_manager_exists)?;
            (p, uid, path)
        }
    };
    let opened = cgroup::open(&path).map_err(|e| match e {
        OpenError::Io(e) => (
            ErrorCode::AttachmentFailed,
            format!("{path} cannot be opened ({e}); try again"),
        ),
        _ => (
            ErrorCode::TargetChanged,
            format!("{path} ended before it could be attached"),
        ),
    })?;
    Ok((process, uid, opened))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Number;

    fn group(terminal: bool) -> GroupSpec {
        GroupSpec {
            key: GroupKey::Launcher("web".into()),
            number: Number::new(1).unwrap(),
            terminal,
        }
    }

    #[test]
    fn fr_grp_3_unavailable_launches_run_unattached_only_when_every_policy_falls_through() {
        assert_eq!(
            unavailable(&group(false), "x", false),
            Outcome::Unattached(UnattachedReason::GroupsUnavailable)
        );
        let Outcome::Refused(code, m) = unavailable(&group(true), "no bpf", false) else {
            panic!("a terminal launcher group is refused");
        };
        assert_eq!(code, ErrorCode::GroupsUnavailable);
        assert!(m.contains("launcher:web") && m.contains("may not run"), "{m}");
    }

    #[test]
    fn fr_grp_3_another_users_process_is_not_permitted_and_a_gone_one_changed() {
        let me = Process::current().unwrap();
        let uid = nix::unistd::getuid().as_raw();
        let other = if uid == 0 { 1000 } else { uid + 1 };
        // A non-root caller asking for a process of another uid.
        let peer = Peer {
            process: me,
            uid: other,
        };
        let e = target(peer, Some(me.pid)).unwrap_err();
        assert_eq!(e.0, ErrorCode::NotPermitted, "{}", e.1);
        let e = target(peer, Some(u32::MAX - 1)).unwrap_err();
        assert_eq!(e.0, ErrorCode::TargetChanged);
    }
}
