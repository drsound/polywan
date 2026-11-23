//! Hooks (SPEC.md §8.3, FR-HOOK-1 to FR-HOOK-4): every configured command
//! whose filter selects an event runs with the event as JSON on standard
//! input and as `POLYWAN_*` variables, as `hook_user` with its primary group,
//! in a new process group killed at the timeout, at most four at a time.
//!
//! The notifier runs on the I/O runtime and reads its own bounded queue of
//! the event bus: when every slot is busy the queue fills and the bus drops
//! and counts further events (FR-EV-3); routing never waits (FR-HOOK-4).

use std::sync::Arc;

use serde_json::Value;
use tokio::sync::{Semaphore, watch};
use tracing::{info, warn};

use crate::config::{Hook, Notify};
use crate::doc::Document;
use crate::doc::event::NotifyTestEvent;
use crate::events::{Event, Queue};
use crate::subprocess::{self, End, Spec};

/// Hooks running at the same time (FR-HOOK-3).
pub const CONCURRENCY: usize = 4;
/// Events waiting for the hooks (FR-EV-3).
pub const QUEUE: usize = 256;

/// The environment of a hook run (FR-HOOK-2): each variable only when the
/// event has the field, strings as they are, other values as JSON;
/// `POLYWAN_OBJECT` as `KIND:NAME`, `POLYWAN_CODE` only for an event that
/// carries a code. The subprocess adds `PATH` alone.
pub fn environment(e: &Event) -> Vec<(String, String)> {
    let fields = e.body.fields();
    let text = |k: &str| match fields.get(k) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => Some(other.to_string()),
    };
    let mut env = vec![
        ("POLYWAN_EVENT".to_owned(), e.kind().to_owned()),
        ("POLYWAN_OBJECT".to_owned(), e.object.label()),
    ];
    let optional = [
        ("POLYWAN_UPLINK", e.object.uplink.clone()),
        ("POLYWAN_FAMILY", e.object.family.map(|f| f.key().to_owned())),
        ("POLYWAN_OLD", text("old")),
        ("POLYWAN_NEW", text("new")),
        ("POLYWAN_REASON", text("reason")),
        ("POLYWAN_CODE", e.code.map(|c| c.as_str().to_owned())),
    ];
    env.extend(optional.into_iter().filter_map(|(k, v)| Some((k.to_owned(), v?))));
    env
}

/// Whether a hook's filter selects an event type.
pub fn selects(hook: &Hook, kind: &str) -> bool {
    hook.events.as_ref().is_none_or(|list| list.iter().any(|k| k == kind))
}

/// What every hook run for one event receives (FR-HOOK-2): the event's
/// JSON on standard input and its environment, built once per event.
pub struct EventInput {
    input: Vec<u8>,
    env: Vec<(String, String)>,
}

impl EventInput {
    pub fn of(event: &Event) -> EventInput {
        EventInput {
            input: serde_json::to_vec(event).unwrap_or_default(),
            env: environment(event),
        }
    }
}

/// The run of one hook for one event, with the event's [`EventInput`].
pub fn spec(hook: &Hook, event: &EventInput, user: (u32, u32)) -> Option<Spec> {
    run_spec(hook, event.input.clone(), event.env.clone(), user)
}

/// The run of one hook for the notification test's synthetic event
/// (FR-MAIL-4): only its type in the environment, the event having no
/// other field of FR-HOOK-2.
pub fn test_spec(hook: &Hook, event: &NotifyTestEvent, user: (u32, u32)) -> Option<Spec> {
    let env = vec![("POLYWAN_EVENT".to_owned(), "notify_test".to_owned())];
    run_spec(hook, event.to_json(), env, user)
}

fn run_spec(hook: &Hook, input: Vec<u8>, env: Vec<(String, String)>, user: (u32, u32)) -> Option<Spec> {
    let (program, args) = hook.command.split_first()?;
    Some(Spec {
        program: program.into(),
        args: args.to_vec(),
        env,
        uid: user.0,
        gid: user.1,
        input,
        capture_stdout: true,
        supervise_descendants: true,
        input_may_go_unread: true,
        timeout: hook.timeout,
    })
}

/// Why the hook user cannot run hooks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It resolves to UID 0 or primary GID 0 (FR-HOOK-3's
    /// `hook_user_invalid`).
    Privileged(String),
    /// It does not exist or cannot be looked up.
    Unresolved(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Privileged(why) | Refused::Unresolved(why) => f.write_str(why),
        }
    }
}

/// The uid and gid of the hook user, looked up on the blocking pool. An
/// account with UID 0 is refused: it would keep the daemon's capabilities;
/// so is one whose primary group is GID 0, root's group (FR-HOOK-3).
pub async fn resolve_user(name: &str) -> Result<(u32, u32), Refused> {
    let owned = name.to_owned();
    let (uid, gid) = tokio::task::spawn_blocking(move || crate::identity::user(&owned))
        .await
        .map_err(|e| Refused::Unresolved(e.to_string()))?
        .map_err(|e| Refused::Unresolved(e.to_string()))?
        .map(|u| (u.uid, u.gid))
        .ok_or_else(|| Refused::Unresolved(format!("hook user {name:?} not found")))?;
    if uid == 0 {
        return Err(Refused::Privileged(uid_zero(name)));
    }
    if gid == 0 {
        return Err(Refused::Privileged(gid_zero(name)));
    }
    Ok((uid, gid))
}

/// What the status shows of the hook user (FR-HOOK-3): why no hook runs
/// while it resolves to UID 0 or GID 0, `None` otherwise. Written by the
/// hooks notifier, which resolves the user of the configuration in force
/// at each event and reload, and by notification tests only while their
/// configuration is still the one in force (Codex PK13C-C7, C8); read by
/// the State, whose damped `detection_changed` for `hook_user_invalid` is
/// the log of its start and end (PK13C-C5).
#[derive(Debug)]
pub struct UserState(watch::Sender<Option<String>>);

impl Default for UserState {
    fn default() -> UserState {
        UserState(watch::channel(None).0)
    }
}

impl UserState {
    pub fn subscribe(&self) -> watch::Receiver<Option<String>> {
        self.0.subscribe()
    }

    /// The hook user of `notify` resolved now: its ids, or why no hook
    /// may run as it (a user that does not resolve is logged at each
    /// event); shown while `notify` is still the configuration in force.
    pub async fn resolve(
        &self,
        notify: &Arc<Notify>,
        config: &watch::Receiver<Arc<Notify>>,
    ) -> Result<(u32, u32), Refused> {
        let name = &notify.hook_user;
        let r = resolve_user(name).await;
        self.publish(&r, notify, config);
        if let Err(Refused::Unresolved(why)) = &r {
            warn!(user = %name, "hooks not run: {why}");
        }
        r
    }

    /// Shows `r` while `notify` is the configuration in force (`config`'s
    /// current value), judged under the channel's lock after the
    /// resolution: a resolution of a configuration replaced meanwhile never
    /// overwrites a newer one's (Codex PK13C-C7..C9).
    pub fn publish(&self, r: &Result<(u32, u32), Refused>, notify: &Notify, config: &watch::Receiver<Arc<Notify>>) {
        let invalid = match r {
            Err(Refused::Privileged(why)) => Some(why.clone()),
            _ => None,
        };
        self.show(invalid, notify, config);
    }

    fn show(&self, invalid: Option<String>, notify: &Notify, config: &watch::Receiver<Arc<Notify>>) {
        self.0.send_if_modified(|v| {
            let changed = *v != invalid && std::ptr::eq(&**config.borrow(), notify);
            if changed {
                *v = invalid;
            }
            changed
        });
    }

    /// `notify` configures no hook: nothing to show while it is in force.
    pub fn clear(&self, notify: &Arc<Notify>, config: &watch::Receiver<Arc<Notify>>) {
        self.show(None, notify, config);
    }
}

/// Why a hook user with UID 0 is refused.
pub fn uid_zero(name: &str) -> String {
    format!("hook user {name:?} has UID 0, which keeps capabilities; hooks run without any")
}

/// Why a hook user whose primary group is GID 0 is refused.
pub fn gid_zero(name: &str) -> String {
    format!("hook user {name:?} has GID 0 as its primary group, root's group; hooks run without root's privileges")
}

/// Runs a hook and logs how it ended, with its output (FR-HOOK-3).
pub async fn run_logged(spec: Spec, kind: &str) -> End {
    let program = spec.program.display().to_string();
    let o = subprocess::run(&spec).await;
    if o.end.success() {
        info!(hook = %program, event = kind, stdout = %o.stdout.escaped(), stderr = %o.stderr.escaped(), "hook finished");
    } else {
        // Under the packaged unit, the service's sandbox may be what
        // stopped it: where its limits and exceptions are.
        warn!(hook = %program, event = kind, end = %o.end, stdout = %o.stdout.escaped(), stderr = %o.stderr.escaped(), sandbox = %crate::cli::sandbox_documentation(), "hook failed");
    }
    o.end
}

/// The hooks notifier: `events` from the bus, the notification settings
/// from `config` (changed by reloads).
/// `slots` is the concurrency limit, shared with notification tests.
/// Failed runs count in `failures`. The hook user is resolved at each
/// event and at each reload, so that `user` shows an account turned
/// privileged at run time (FR-HOOK-3).
pub async fn notifier(
    mut events: Queue,
    mut config: watch::Receiver<Arc<Notify>>,
    slots: Arc<Semaphore>,
    failures: Arc<crate::metrics::Failures>,
    user: Arc<UserState>,
) {
    let mut reloads = true;
    loop {
        let event = tokio::select! {
            e = events.recv() => match e {
                Some(e) => e,
                None => return,
            },
            changed = config.changed(), if reloads => {
                if changed.is_err() {
                    reloads = false;
                }
                reloaded(&mut config, &user).await;
                continue;
            }
        };
        // A reload not seen yet is handled first, whichever branch won
        // (Codex PK13C-C6).
        if config.has_changed().unwrap_or(false) {
            reloaded(&mut config, &user).await;
        }
        let notify = Arc::clone(&config.borrow());
        let wanted: Vec<&Hook> = notify.hooks.iter().filter(|h| selects(h, event.kind())).collect();
        if wanted.is_empty() {
            continue;
        }
        let Ok(ids) = user.resolve(&notify, &config).await else {
            continue;
        };
        let input = EventInput::of(&event);
        for hook in wanted {
            let Some(spec) = spec(hook, &input, ids) else { continue };
            // FR-HOOK-3: at most four at a time; waiting here lets the
            // queue fill, never the State task.
            let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                return;
            };
            let kind = event.kind();
            let failures = Arc::clone(&failures);
            tokio::spawn(async move {
                if !run_logged(spec, kind).await.success() {
                    crate::metrics::Failures::add(&failures.hook);
                }
                drop(permit);
            });
        }
    }
}

/// A reload: the hook user of the new configuration resolved at once, or
/// nothing shown when it configures no hook.
async fn reloaded(config: &mut watch::Receiver<Arc<Notify>>, user: &UserState) {
    let notify = Arc::clone(&config.borrow_and_update());
    if notify.hooks.is_empty() {
        user.clear(&notify, config);
    } else {
        let _ = user.resolve(&notify, config).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::model::Family;

    fn event() -> Event {
        Event {
            seq: 3,
            instance: "i".into(),
            time: "t".into(),
            body: crate::events::EventBody::ActiveSetChanged {
                old: vec!["a".into(), "b".into()],
                new: vec!["a".into()],
            },
            object: crate::doc::Object::family(Family::V4),
            message: "m".into(),
            code: None,
            related: Vec::new(),
            findings: Vec::new(),
        }
    }

    #[test]
    fn the_environment_carries_the_event() {
        let env = environment(&event());
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("POLYWAN_EVENT"), Some("active_set_changed"));
        assert_eq!(get("POLYWAN_UPLINK"), None, "set only when the event has it");
        assert_eq!(get("POLYWAN_REASON"), None);
        assert_eq!(get("POLYWAN_FAMILY"), Some("ipv4"));
        assert_eq!(get("POLYWAN_OLD"), Some(r#"["a","b"]"#));
        assert_eq!(get("POLYWAN_NEW"), Some(r#"["a"]"#));
        assert_eq!(get("POLYWAN_OBJECT"), Some("family:ipv4"));
        assert_eq!(get("POLYWAN_CODE"), None);
        let mut coded = event();
        coded.code = Some(crate::doc::Code::ApplyFailed);
        let env = environment(&coded);
        assert!(
            env.iter()
                .any(|(k, v)| k == "POLYWAN_CODE" && v == crate::doc::Code::ApplyFailed.as_str())
        );
    }

    /// FR-HOOK-3: the status follows each resolution: set while the user
    /// resolves to UID 0, cleared when it resolves otherwise or no hook is
    /// configured; a user that does not exist is not this finding.
    #[tokio::test]
    async fn the_user_state_follows_each_resolution() {
        let notify = |user: &str| {
            Arc::new(Notify {
                coalesce: Duration::from_secs(30),
                email: None,
                hooks: Vec::new(),
                hook_user: user.into(),
            })
        };
        let (tx, config) = watch::channel(notify("root"));
        let s = UserState::default();
        let rx = s.subscribe();
        let root = Arc::clone(&config.borrow());
        assert!(matches!(s.resolve(&root, &config).await, Err(Refused::Privileged(_))));
        assert!(rx.borrow().as_deref().is_some_and(|w| w.contains("UID 0")));
        let missing = notify("polywan-no-such-user");
        tx.send_replace(Arc::clone(&missing));
        assert!(matches!(
            s.resolve(&missing, &config).await,
            Err(Refused::Unresolved(_))
        ));
        assert!(rx.borrow().is_none());
        // A resolution of a configuration replaced meanwhile shows nothing
        // (Codex PK13C-C9), nor does a clearing of one.
        let _ = s.resolve(&root, &config).await;
        assert!(rx.borrow().is_none(), "stale");
        tx.send_replace(Arc::clone(&root));
        let _ = s.resolve(&root, &config).await;
        assert!(rx.borrow().is_some());
        s.clear(&missing, &config);
        assert!(rx.borrow().is_some(), "stale clearing");
        s.clear(&root, &config);
        assert!(rx.borrow().is_none());
    }

    #[test]
    fn filters_select_event_types() {
        let mut h = Hook {
            command: vec!["/bin/true".into()],
            events: None,
            timeout: Duration::from_secs(1),
        };
        assert!(selects(&h, "daemon_started"));
        h.events = Some(vec!["path_state_changed".into()]);
        assert!(selects(&h, "path_state_changed"));
        assert!(!selects(&h, "daemon_started"));
        let s = spec(&h, &EventInput::of(&event()), (65534, 65534)).unwrap();
        assert_eq!((s.uid, s.gid, s.timeout), (65534, 65534, Duration::from_secs(1)));
        let input: Value = serde_json::from_slice(&s.input).unwrap();
        assert_eq!(input["type"], "active_set_changed");
    }
}
