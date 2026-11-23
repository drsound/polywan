//! The launcher's boundary rules (FR-GRP-3, design note 15 D3, D4): which
//! control group a caller may put into a launcher group, decided from the
//! caller's uid and the control group's path, compared by components.
//!
//! A user's own manager is `user@UID.service` at its standard place,
//! `/user.slice/user-UID.slice/user@UID.service`, whose subtree systemd
//! delegates to that user; nothing else counts as a user manager, so a
//! directory a user names `user@0.service` inside their own subtree is
//! still theirs. Every other control group belongs to the system manager.

use std::path::{Path, PathBuf};

use super::cgroup;
use crate::doc::ErrorCode;

/// Who asks (`SO_PEERCRED`'s uid).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Root,
    User(u32),
}

impl Caller {
    pub fn of(uid: u32) -> Caller {
        if uid == 0 { Caller::Root } else { Caller::User(uid) }
    }
}

/// The manager a control group belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manager {
    System,
    /// The user manager of this uid, at its standard place.
    User(u32),
}

/// Where a control group sits: its manager, the unit of that manager that
/// holds it (the first component below the manager's slices), and whether
/// it is that unit's own control group rather than a directory below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place<'a> {
    pub manager: Manager,
    pub unit: Option<&'a str>,
    pub direct: bool,
}

/// The place of the control group at `path`; `None` for a path that is
/// not a plain hierarchy-relative one.
pub fn place(path: &str) -> Option<Place<'_>> {
    let c = cgroup::components(path)?;
    let mut manager = Manager::System;
    let mut rest = &c[..];
    if c.len() >= 3 && c[0] == "user.slice" {
        // The number written as systemd writes it (no sign, no leading
        // zero), the same in the slice and the manager.
        let uid = cgroup::uid_in(c[2], "user@", ".service");
        if let Some(uid) = uid
            && cgroup::uid_in(c[1], "user-", ".slice") == Some(uid)
        {
            manager = Manager::User(uid);
            rest = &c[3..];
        }
    }
    let at = rest.iter().position(|x| !x.ends_with(".slice"));
    Some(Place {
        manager,
        unit: at.map(|i| rest[i]),
        direct: at.is_some_and(|i| i + 1 == rest.len()),
    })
}

impl Place<'_> {
    /// Its unit's own control group, of one of these kinds (`.scope`,
    /// `.service`), never a manager's own `init.scope`.
    fn unit_of(&self, kinds: &[&str]) -> bool {
        self.direct
            && self
                .unit
                .is_some_and(|u| u != "init.scope" && kinds.iter().any(|k| u.ends_with(k)))
    }
}

/// The control group of the user manager of `uid` (hierarchy-relative).
pub fn user_manager(uid: u32) -> String {
    format!("/user.slice/user-{uid}.slice/user@{uid}.service")
}

/// A refusal: its code and its message (FR-API-3).
pub type Refusal = (ErrorCode, String);

fn no_manager(uid: u32, user_manager_exists: &dyn Fn(u32) -> bool) -> Refusal {
    if user_manager_exists(uid) {
        (
            ErrorCode::InvalidScope,
            "run the program with polywan launch from your own session: the process is not in a scope of your user manager".into(),
        )
    } else {
        (
            ErrorCode::NoUserManager,
            "log in through a session that starts your user manager (systemd --user), then launch again: you have no user manager".into(),
        )
    }
}

/// PolyWAN's own control group is never attached, nor one around it; when
/// it cannot be read nothing is (Codex d2: never fail open).
fn outside_own(path: &str, own: Option<&str>) -> Result<(), Refusal> {
    match own.filter(|o| cgroup::components(o).is_some()) {
        // FR-GRP-1: answered `attachment_failed`, like a handshake.
        None => Err((
            ErrorCode::AttachmentFailed,
            "PolyWAN cannot read its own control group, so it attaches nothing now (see the daemon's log); try again later".into(),
        )),
        Some(own) if cgroup::nested(path, own) => Err((
            ErrorCode::InvalidScope,
            format!("choose another scope: {path} holds PolyWAN itself"),
        )),
        Some(_) => Ok(()),
    }
}

/// `POST /v1/launch` (D3): the caller's own control group `path` may be
/// attached for its launch. `own` is PolyWAN's control group.
pub fn launch_scope(
    caller: Caller,
    path: &str,
    own: Option<&str>,
    user_manager_exists: &dyn Fn(u32) -> bool,
) -> Result<(), Refusal> {
    let Some(p) = place(path) else {
        return Err((ErrorCode::InvalidScope, format!("{path} is not a control group")));
    };
    // A user's process outside its own manager is refused for that, the
    // accurate reason, before PolyWAN's own control group is considered.
    if let (Caller::User(u), m) = (caller, p.manager)
        && m != Manager::User(u)
    {
        return Err(no_manager(u, user_manager_exists));
    }
    outside_own(path, own)?;
    // A user's control group is below its own manager by now.
    match (caller, p.manager) {
        (Caller::User(_), _) if p.unit_of(&[".scope"]) => Ok(()),
        (Caller::User(_), _) => Err((
            ErrorCode::InvalidScope,
            format!(
                "run the program with polywan launch, which starts it in a scope of its own: {path} is not a scope's own control group"
            ),
        )),
        (Caller::Root, Manager::System) if p.unit_of(&[".scope"]) => Ok(()),
        (Caller::Root, _) => Err((
            ErrorCode::InvalidScope,
            format!(
                "run the program with polywan launch, which starts it in a scope of the system manager: {path} is not one"
            ),
        )),
    }
}

/// `attach NAME --pid PID` (D4): the control group `path` of a process of
/// `target_uid` may be attached at `caller`'s request.
pub fn pid_target(
    caller: Caller,
    target_uid: u32,
    path: &str,
    own: Option<&str>,
    user_manager_exists: &dyn Fn(u32) -> bool,
) -> Result<(), Refusal> {
    if let Caller::User(u) = caller
        && target_uid != u
    {
        return Err((
            ErrorCode::NotPermitted,
            "attach one of your own processes: this process belongs to another user".into(),
        ));
    }
    let Some(p) = place(path) else {
        return Err((ErrorCode::InvalidScope, format!("{path} is not a control group")));
    };
    if let (Manager::System, Some(unit)) = (p.manager, p.unit)
        && unit.ends_with(".service")
    {
        return Err((
            ErrorCode::SystemService,
            format!(
                "select it with unit = \"{unit}\" in a local policy: the process belongs to the system service {unit}"
            ),
        ));
    }
    if let (Caller::User(u), m) = (caller, p.manager)
        && m != Manager::User(u)
    {
        return Err(no_manager(u, user_manager_exists));
    }
    outside_own(path, own)?;
    let unit = p.unit_of(&[".scope", ".service"]);
    // A user's control group is below its own manager by now.
    match (caller, p.manager) {
        (Caller::User(_), _) if unit => Ok(()),
        (Caller::User(_), _) => Err((
            ErrorCode::InvalidScope,
            format!(
                "attach a process that runs directly in a scope or service of your user manager: {path} is neither"
            ),
        )),
        (Caller::Root, Manager::User(_)) if unit => Ok(()),
        (Caller::Root, Manager::System) if p.unit_of(&[".scope"]) => Ok(()),
        (Caller::Root, _) => Err((
            ErrorCode::InvalidScope,
            format!(
                "attach a process of a scope or service of a user manager, or of a scope of the system manager: {path} is neither"
            ),
        )),
    }
}

/// Whether the user manager of `uid` has its control group now.
pub fn user_manager_exists(uid: u32) -> bool {
    Path::new(cgroup::ROOT)
        .join(user_manager(uid).trim_start_matches('/'))
        .is_dir()
}

// The launcher's side (D1, D2).

/// The user's message bus (D1): `$XDG_RUNTIME_DIR/bus` when that directory
/// is the caller's own (`owner` its owner's uid), otherwise the runtime
/// directory systemd-logind gives the user, `/run/user/UID` (`sudo -u` and
/// `runuser` keep the invoking user's variable).
pub fn user_bus(uid: u32, xdg_runtime_dir: Option<(&Path, u32)>) -> PathBuf {
    match xdg_runtime_dir {
        Some((dir, owner)) if dir.is_absolute() && owner == uid => dir.join("bus"),
        _ => PathBuf::from(format!("/run/user/{uid}/bus")),
    }
}

/// A path as a D-Bus address value: bytes outside the optionally-escaped
/// set percent-encoded, so that no `,`, `;` or `=` changes the address.
fn address_value(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::new();
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_/.\\*".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// The transient scope's unit name for a launch into `group` (D2).
pub fn scope_name(group: &str, random: u32) -> String {
    format!("polywan-{group}-{random:08x}.scope")
}

/// The launcher's failure, with its exit status: 1 when the program may
/// not run (FR-GRP-3); 126 or 127 when it cannot be executed, as `env`.
#[derive(Debug)]
pub struct Exit(pub u8);

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "exit status {}", self.0)
    }
}

impl std::error::Error for Exit {}

/// How long the manager may take to start the scope.
const SCOPE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a busy daemon is asked again (a busy answer is immediate).
/// Separately, each request waits for its answer up to `REQUEST_TIMEOUT`
/// (the daemon answers within FR-API-4's 10 s), so the launcher waits at
/// most about this, one retry interval and one request's timeout; a
/// request it gave up on may still be completed by the daemon, which then
/// reconciles that attachment like any other (FR-API-3).
const BUSY_FOR: std::time::Duration = std::time::Duration::from_secs(10);

/// `polywan launch NAME -- PROGRAM [ARGS]` (FR-GRP-3): a scope of its own
/// in the caller's manager, attached by the daemon, then PROGRAM in place
/// of the launcher. Returns only when PROGRAM does not run.
pub async fn run(socket: &Path, group: &str, program: &[std::ffi::OsString]) -> Exit {
    use std::os::unix::process::CommandExt;
    let fail = |m: String| {
        eprintln!("polywan launch: {m}");
        Exit(1)
    };
    let Some((exe, args)) = program.split_first() else {
        return fail("name the program to run after --".into());
    };
    let scope = match tokio::time::timeout(SCOPE_WAIT, start_scope(group)).await {
        Ok(Ok(s)) => s,
        Ok(Err(m)) => return fail(m),
        Err(_) => {
            return fail(format!(
                "the program does not run: the service manager did not start its scope within {} s",
                SCOPE_WAIT.as_secs()
            ));
        }
    };
    match ask(socket, group).await {
        Ok(super::handshake::Outcome::Attached) => {}
        Ok(super::handshake::Outcome::AttachedUnrecorded) => eprintln!(
            "polywan launch: warning: if PolyWAN restarts while {} runs, start it again with polywan launch so that the processes it moves into scopes of their own stay in group launcher:{group}. Why: PolyWAN could not record this launch (its log says why)",
            exe.to_string_lossy()
        ),
        // FR-API-3: a launch runs unattached only when groups are
        // unavailable; any other reason is not a launch's answer.
        Ok(super::handshake::Outcome::Unattached(crate::doc::UnattachedReason::GroupsUnavailable)) => eprintln!(
            "polywan launch: warning: {} runs outside group launcher:{group}, so its connections follow the policies after the group's (groups are unavailable on this system: polywan status says why)",
            exe.to_string_lossy()
        ),
        Ok(super::handshake::Outcome::Unattached(r)) => {
            return fail(format!(
                "{} does not run: PolyWAN's answer (unattached, {}) is not one a launch can receive; check that the installed polywan binary is the running daemon's release",
                exe.to_string_lossy(),
                r.as_str()
            ));
        }
        Ok(super::handshake::Outcome::Refused(code, m)) => {
            return fail(format!(
                "{} does not run: {m} ({})",
                exe.to_string_lossy(),
                code.as_str()
            ));
        }
        Err(m) => return fail(format!("{} does not run: {m}", exe.to_string_lossy())),
    }
    tracing::debug!("{scope} attached to launcher:{group}");
    let e = std::process::Command::new(exe).args(args).exec();
    eprintln!("polywan launch: {} cannot be run: {e}", exe.to_string_lossy());
    Exit(if e.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

/// The daemon's answer to `POST /v1/launch`, a busy daemon asked again.
async fn ask(socket: &Path, group: &str) -> Result<super::handshake::Outcome, String> {
    use super::handshake::{REQUEST_TIMEOUT, RETRY_EVERY, Reading, read};
    let body = serde_json::json!({ "launcher": group }).to_string();
    let start = tokio::time::Instant::now();
    loop {
        let r = crate::cli::call(
            socket,
            hyper::Method::POST,
            "/v1/launch",
            Some(body.clone()),
            REQUEST_TIMEOUT,
            false,
        )
        .await;
        match r {
            Ok(r) => match read(r.status, &r.value) {
                Reading::Outcome(o) => return Ok(o),
                Reading::Busy(_) if start.elapsed() < BUSY_FOR => {
                    tokio::time::sleep(RETRY_EVERY).await;
                }
                Reading::Busy(m) => return Err(format!("PolyWAN stayed busy ({m}): try again")),
                Reading::Uninterpretable(m) => {
                    return Err(format!(
                        "PolyWAN's answer cannot be read ({m}); check that the installed polywan binary is the running daemon's release"
                    ));
                }
            },
            Err(e) => {
                return Err(format!(
                    "check that PolyWAN runs (systemctl status polywan) and that you are a member of its control group (api.group, polywan by default): no answer on {} ({e})",
                    socket.display()
                ));
            }
        }
    }
}

/// Four random bytes for the scope's name.
fn random() -> u32 {
    let mut b = [0u8; 4];
    match getrandom::fill(&mut b) {
        Ok(()) => u32::from_ne_bytes(b),
        Err(_) => {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            t ^ std::process::id()
        }
    }
}

/// Starts this process's scope in the caller's manager (D1, D2) and
/// returns its name once the process is in it.
async fn start_scope(group: &str) -> Result<String, String> {
    use futures_util::StreamExt;
    use std::os::unix::fs::MetadataExt;

    use super::manager::{MANAGER, MANAGER_PATH, SYSTEMD, proxy};
    let uid = nix::unistd::getuid().as_raw();
    let c = if uid == 0 {
        zbus::Connection::system().await.map_err(|e| {
            format!(
                "install and enable D-Bus (the system message bus), then launch again: the program does not run, the system bus cannot be reached ({e})"
            )
        })?
    } else {
        let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        let owned = xdg
            .as_deref()
            .and_then(|d| std::fs::metadata(d).ok().filter(|m| m.is_dir()).map(|m| (d, m.uid())));
        let path = user_bus(uid, owned);
        zbus::connection::Builder::address(format!("unix:path={}", address_value(&path)).as_str())
            .build()
            .await
            .map_err(|e| {
                format!(
                    "install D-Bus's user session (the package dbus-user-session on Debian and Ubuntu), log out and in again, then launch again: the program does not run, your session has no message bus at {} ({e})",
                    path.display()
                )
            })?
    };
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(SYSTEMD)
        .path(MANAGER_PATH)
        .interface(MANAGER)
        .member("JobRemoved")
        .build()
        .map_err(|e| e.to_string())?;
    let mut jobs = zbus::MessageStream::for_match_rule(rule, &c, std::num::NonZeroUsize::new(64))
        .await
        .map_err(|e| format!("the service manager's signals: {e}"))?;
    let manager = proxy(&c, MANAGER_PATH, MANAGER).await.map_err(|e| e.to_string())?;
    let name = scope_name(group, random());
    let props: Vec<(&str, zbus::Variant)> = vec![
        ("PIDs", zbus::Variant::from(vec![std::process::id()])),
        ("CollectMode", zbus::Variant::from("inactive-or-failed")),
        ("Description", zbus::Variant::from(format!("polywan launch {group}"))),
    ];
    let aux: Vec<(&str, Vec<(&str, zbus::Variant)>)> = Vec::new();
    let job: zbus::OwnedObjectPath = manager
        .call("StartTransientUnit", &(name.as_str(), "fail", props, aux))
        .await
        .map_err(|e| {
            let text = e.to_string();
            if uid != 0 && (text.contains("ServiceUnknown") || text.contains("NameHasNoOwner")) {
                format!(
                    "log in through a session that starts your user manager (systemd --user), then launch again: the program does not run, your message bus has no user manager ({text})"
                )
            } else {
                format!("the program does not run: the service manager refused its scope {name} ({text})")
            }
        })?;
    // The control group is the criterion; the job's end wakes the
    // launcher, and a poll beside it covers a lost signal (F9).
    let in_scope = || {
        let here = cgroup::Process::current().and_then(|p| p.cgroup()).unwrap_or_default();
        (here.rsplit('/').next() == Some(name.as_str()), here)
    };
    let mut poll = tokio::time::interval(std::time::Duration::from_millis(100));
    loop {
        tokio::select! {
            m = jobs.next() => {
                let Some(m) = m else { break };
                let Ok(m) = m else { continue };
                let body = m.body();
                let Ok((_, path, _, result)) = body.deserialize::<(u32, zbus::ObjectPath<'_>, String, String)>() else {
                    continue;
                };
                if path.as_str() != job.as_str() {
                    continue;
                }
                if result != "done" {
                    return Err(format!(
                        "the program does not run: the service manager could not start its scope {name} ({result})"
                    ));
                }
                let (inside, here) = in_scope();
                if !inside {
                    return Err(format!(
                        "the program does not run: the launcher is in {here}, not in its scope {name}"
                    ));
                }
                return Ok(name);
            }
            _ = poll.tick() => if in_scope().0 {
                return Ok(name);
            }
        }
    }
    Err("the program does not run: the message bus closed the connection while the scope started".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Caller = Caller::User(1000);
    const OWN: Option<&str> = Some("/system.slice/polywan.service");

    fn exists(_: u32) -> bool {
        true
    }
    fn absent(_: u32) -> bool {
        false
    }

    #[test]
    fn fr_grp_3_places() {
        let p = place("/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope").unwrap();
        assert_eq!(
            (p.manager, p.unit, p.direct),
            (Manager::User(1000), Some("x.scope"), true)
        );
        // Not at the standard place, or inconsistent numbers: the system's.
        for path in [
            "/user.slice/user-1001.slice/user@1000.service/app.slice/x.scope",
            "/user.slice/user-01000.slice/user@01000.service/x.scope",
            "/system.slice/user.slice/user-1000.slice/user@1000.service/x.scope",
            "/user.slice/user-1000.slice/session-3.scope",
        ] {
            assert_eq!(place(path).unwrap().manager, Manager::System, "{path}");
        }
        // A delegated service's directories belong to that service.
        let p = place("/system.slice/d.service/fake.scope").unwrap();
        assert_eq!((p.unit, p.direct), (Some("d.service"), false));
        assert_eq!(place("/").unwrap().unit, None);
        assert_eq!(place("/a/../b"), None);
    }

    #[test]
    fn fr_grp_3_launch_scopes() {
        let scope = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-web-0a0b0c0d.scope";
        assert_eq!(launch_scope(ME, scope, OWN, &exists), Ok(()));
        // Below a scope (a delegated subtree), even named like a manager:
        // not a scope's own control group.
        let nested = "/user.slice/user-1000.slice/user@1000.service/app.slice/d.scope/user@0.service/x.scope";
        assert_eq!(
            launch_scope(ME, nested, OWN, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        let other = scope.replace("1000", "1001");
        assert_eq!(
            launch_scope(ME, &other, OWN, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        // A login session's scope is the system manager's.
        let session = "/user.slice/user-1000.slice/session-3.scope";
        assert_eq!(
            launch_scope(ME, session, OWN, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        assert_eq!(
            launch_scope(ME, session, OWN, &absent).unwrap_err().0,
            ErrorCode::NoUserManager
        );
        let service = "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service";
        assert_eq!(
            launch_scope(ME, service, OWN, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        let init = "/user.slice/user-1000.slice/user@1000.service/init.scope";
        assert_eq!(
            launch_scope(ME, init, OWN, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        // Root: a system manager's scope, never one holding PolyWAN, never
        // a delegated service's directory.
        let own = Some("/user.slice/user-0.slice/session-1.scope");
        assert_eq!(
            launch_scope(Caller::Root, "/system.slice/polywan-web-1.scope", own, &exists),
            Ok(())
        );
        assert_eq!(
            launch_scope(Caller::Root, "/user.slice/user-0.slice/session-1.scope", own, &exists)
                .unwrap_err()
                .0,
            ErrorCode::InvalidScope
        );
        for p in [scope, "/", "/system.slice/d.service/fake.scope", "/init.scope"] {
            assert_eq!(
                launch_scope(Caller::Root, p, OWN, &exists).unwrap_err().0,
                ErrorCode::InvalidScope,
                "{p}"
            );
        }
    }

    #[test]
    fn fr_grp_3_a_users_process_outside_its_manager_is_refused_for_that() {
        // In PolyWAN's own control group (a shared login session): the
        // manager rule answers first, for a user.
        let own = Some("/user.slice/user-0.slice/session-1.scope");
        let session = "/user.slice/user-0.slice/session-1.scope";
        assert_eq!(
            launch_scope(ME, session, own, &absent).unwrap_err().0,
            ErrorCode::NoUserManager
        );
        assert_eq!(
            pid_target(ME, 1000, session, own, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        assert!(
            pid_target(ME, 1000, session, own, &exists)
                .unwrap_err()
                .1
                .contains("user manager")
        );
    }

    #[test]
    fn fr_grp_3_own_control_group_unknown_attaches_nothing() {
        let scope = "/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope";
        for own in [None, Some("relative")] {
            assert_eq!(
                launch_scope(ME, scope, own, &exists).unwrap_err().0,
                ErrorCode::AttachmentFailed
            );
            assert_eq!(
                pid_target(ME, 1000, scope, own, &exists).unwrap_err().0,
                ErrorCode::AttachmentFailed
            );
        }
    }

    #[test]
    fn fr_grp_3_pid_targets() {
        let app = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.x.X-42.scope";
        let svc = "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service";
        assert_eq!(pid_target(ME, 1000, app, OWN, &exists), Ok(()));
        assert_eq!(pid_target(ME, 1000, svc, OWN, &exists), Ok(()));
        assert_eq!(
            pid_target(ME, 1001, app, OWN, &exists).unwrap_err().0,
            ErrorCode::NotPermitted
        );
        let system = "/system.slice/cron.service";
        let e = pid_target(ME, 1000, system, OWN, &exists).unwrap_err();
        assert_eq!(e.0, ErrorCode::SystemService);
        assert!(e.1.contains("unit = \"cron.service\""), "{}", e.1);
        assert_eq!(
            pid_target(Caller::Root, 0, system, OWN, &exists).unwrap_err().0,
            ErrorCode::SystemService
        );
        // A delegated service's sub-directory is still that service.
        let fake = "/system.slice/d.service/fake.scope";
        assert_eq!(
            pid_target(Caller::Root, 0, fake, OWN, &exists).unwrap_err().0,
            ErrorCode::SystemService
        );
        let sub = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        assert_eq!(
            pid_target(ME, 1000, sub, OWN, &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
        // Root: any user manager's, or a system scope outside PolyWAN's.
        assert_eq!(pid_target(Caller::Root, 1000, app, OWN, &exists), Ok(()));
        let session = "/user.slice/user-0.slice/session-1.scope";
        assert_eq!(pid_target(Caller::Root, 0, session, OWN, &exists), Ok(()));
        assert_eq!(
            pid_target(Caller::Root, 0, session, Some(session), &exists)
                .unwrap_err()
                .0,
            ErrorCode::InvalidScope
        );
        assert_eq!(
            pid_target(Caller::Root, 1000, app, Some(app), &exists).unwrap_err().0,
            ErrorCode::InvalidScope
        );
    }

    #[test]
    fn fr_grp_3_the_users_bus() {
        let mine = Path::new("/run/user/1000");
        assert_eq!(user_bus(1000, Some((mine, 1000))), PathBuf::from("/run/user/1000/bus"));
        let elsewhere = Path::new("/tmp/rt");
        assert_eq!(user_bus(1000, Some((elsewhere, 1000))), PathBuf::from("/tmp/rt/bus"));
        // sudo -u keeps root's variable: the user's own directory instead.
        assert_eq!(
            user_bus(1000, Some((Path::new("/run/user/0"), 0))),
            PathBuf::from("/run/user/1000/bus")
        );
        assert_eq!(user_bus(1000, None), PathBuf::from("/run/user/1000/bus"));
        assert_eq!(
            user_bus(1000, Some((Path::new("rel"), 1000))),
            PathBuf::from("/run/user/1000/bus")
        );
    }

    #[test]
    fn fr_grp_3_bus_address_escaped() {
        assert_eq!(address_value(Path::new("/run/user/1000/bus")), "/run/user/1000/bus");
        assert_eq!(
            address_value(Path::new("/tmp/a,guid=x;b/bus")),
            "/tmp/a%2cguid%3dx%3bb/bus"
        );
    }

    #[test]
    fn fr_grp_3_scope_names() {
        assert_eq!(scope_name("web", 0xab), "polywan-web-000000ab.scope");
    }
}
