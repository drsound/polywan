//! The groups task's launch attachments (FR-GRP-3, design note 15 D3–D7).
//!
//! A launch attachment is an ordinary attachment `(group, cgroup_id)` of a
//! launcher group, pinned and recorded with its path. It differs from a
//! `unit` group's in three ways:
//!
//! - **Requests.** It is made only at a request (`POST /v1/launch`, `attach
//!   NAME --pid`), through the control group the request opened (C3), in
//!   the order attach, record, pin (D5), and acknowledged only after the
//!   requester is revalidated; a request's own fresh attachment is removed
//!   when the revalidation fails, a reused one stays (F7). A failure is
//!   answered and reported once, never retried in the background (D7 b,
//!   night decision 43).
//! - **Verification.** It is verified by the watcher's events (a removed
//!   scope gives its parent's `IN_DELETE`, M5), by full reconciliations and
//!   at the start, never by every pass (D7 a). Events are hints: an
//!   attachment is removed only when its recorded path is absent or holds
//!   another control group (F1). While one cannot be watched, or the
//!   watcher is not running, every launch attachment is checked each
//!   minute (D6).
//! - **Adoption.** A start adopts a launch pin by its record entry's path,
//!   or, without one, by the path a bounded walk of the hierarchy finds for
//!   its link's control group ("coverage unknown"); over the bound or on a
//!   read error the pin is kept and inspected again, never removed (C6).
//!
//! - **Precedence of `unit` groups** (FR-GRP-1). A request for a control
//!   group that a usable `unit` group's attachment covers is refused with
//!   `covered_by_unit` before anything is attached, the remedy being to
//!   run the program without the launcher; an attachment the unit comes to
//!   cover is removed once the unit's is made, and its scope then shown
//!   under its group while it lives, for this run of the daemon, and not
//!   attached again. Before the unit's own attachment exists nothing of
//!   this applies: requests are accepted and pins adopted as without it.
//!
//! None of it waits for the system manager (C11).

use super::super::launch::{Caller, pid_target};
use super::super::request::{self, Request};
use super::*;
use crate::doc::ErrorCode;

/// The check of every launch attachment while one is unwatched (D6).
const SWEEP: Duration = Duration::from_secs(60);

/// The watcher's next event; never ready without a watcher.
pub(super) async fn next_event(events: &mut Option<WatchStream>) -> Option<WatchEvent> {
    use futures_util::StreamExt;
    match events {
        Some(s) => s.next().await,
        None => std::future::pending().await,
    }
}

/// The path's parent, `None` for a top-level control group.
fn parent_of(path: &str) -> Option<String> {
    let c = cgroup::components(path)?;
    (c.len() >= 2).then(|| format!("/{}", c[..c.len() - 1].join("/")))
}

/// The path's ancestors below the root, nearest last.
pub(super) fn ancestors(path: &str) -> Vec<String> {
    let Some(c) = cgroup::components(path) else {
        return Vec::new();
    };
    (1..c.len()).map(|n| format!("/{}", c[..n].join("/"))).collect()
}

pub(super) fn last_component(path: &str) -> Option<&str> {
    cgroup::components(path)?.last().copied()
}

/// The uid of the user manager the control group at `path` belongs to.
pub(super) fn place_uid(path: &str) -> Option<u32> {
    match super::super::launch::place(path)?.manager {
        super::super::launch::Manager::User(u) => Some(u),
        super::super::launch::Manager::System => None,
    }
}

/// Whether `path` is a unit of application `id` where the tree finds one
/// (below `app.slice` or `app-graphical.slice` of its manager, through
/// slices).
pub(super) fn app_shape(path: &str, id: &str) -> bool {
    let Some(c) = cgroup::components(path) else {
        return false;
    };
    let mut place = tree::Place::Root;
    for (i, name) in c.iter().enumerate() {
        match place.child(name) {
            tree::Child::Node(p) => place = p,
            tree::Child::Unit(_) if i + 1 == c.len() => {
                return matches!(super::super::apps::parse(name), super::super::apps::Parsed::App(a) if a.id == id);
            }
            _ => return false,
        }
    }
    false
}

/// A launch attachment's scope, as its check finds it (F1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    /// Its recorded path holds the link's control group.
    Holds,
    /// The path is absent or holds another control group.
    Ended,
    /// The pin is gone (removed by someone else).
    PinGone,
    /// The path or the link cannot be read now (EACCES included).
    Unknown,
}

pub(super) fn scope<K: Kernel>(k: &mut K, path: &str, pin: &Path) -> Scope {
    match k.open(path) {
        Err(OpenError::Io(_)) => Scope::Unknown,
        Err(_) => Scope::Ended,
        Ok(o) => match k.inspect(pin) {
            Inspection::Facts(f) if f.cgroup_id.is_some_and(|id| cgroup::designates(o.inode, id)) => Scope::Holds,
            Inspection::Facts(_) => Scope::Ended,
            Inspection::Gone => Scope::PinGone,
            Inspection::Unknown(_) => Scope::Unknown,
        },
    }
}

enum WatchFail {
    Gone,
    Other(String),
}

/// The refusal of a launch or of `attach NAME --pid` on the control group
/// at `path`, which the `unit` group `by` covers through its attachment on
/// `cgroup` (FR-GRP-1, FR-GRP-3): the remedy first.
fn covered_text(launcher: &str, by: &GroupKey, cgroup: &str, path: &str, pid: bool) -> String {
    let unit = match by {
        GroupKey::Unit(u) => u.as_str(),
        _ => "",
    };
    let remedy = if pid {
        "leave the process as it is"
    } else {
        "run it without polywan launch"
    };
    // A launch is its user's own request.
    let reach = if !pid && place_uid(path).is_some() {
        "everything in your session".to_owned()
    } else {
        format!("everything in {cgroup}")
    };
    format!(
        "{remedy}. Why: the policy for {unit} applies to {reach} and takes precedence over the launcher group \"{launcher}\"; only the administrator can change that, by removing or narrowing the policy for {unit}"
    )
}

impl<K: Kernel> Task<K> {
    /// Whether a waiting pin is a launcher or `application` group's
    /// (adopted by its record's path, 16 D4).
    pub(super) fn launch_pin(&self, pin: &Path) -> bool {
        matches!(
            self.waiting.get(pin),
            Some((Name::Group { group, .. }, _)) if self.group(*group).is_some_and(|g| g.dynamic())
        )
    }

    pub(super) fn launch_keys(&self) -> BTreeSet<(Number, u64)> {
        self.attachments
            .iter()
            .filter(|(_, a)| a.dynamic())
            .map(|(k, _)| *k)
            .collect()
    }

    /// The launch part of a pass (C11).
    pub(super) async fn launch_pass(&mut self) {
        // PolyWAN's own control group first: a `unit` group that holds it
        // covers nothing (FR-GRP-1's precedence).
        self.own().await;
        self.prune_covered();
        // Pins found at the start first: never an application attached
        // twice (S7a).
        self.judge_launch_pins().await;
        self.tree_pass().await;
        self.attach_apps().await;
        self.follow_pass().await;
        for key in std::mem::take(&mut self.watch.removing) {
            let Some(cgroup) = self.attachments.get(&key).map(|a| a.cgroup.clone()) else {
                continue;
            };
            // Whether its removal was asked only for a `unit` group's
            // cover, and is not owed for another reason as well.
            let yielding = self.yielding.remove(&key);
            match self.covering(&cgroup) {
                // One that a `unit` group covers is recorded as covered
                // once its pin is gone, not before.
                Some((by, _)) => {
                    if self.remove_covered(key, &by).await {
                        tracing::info!(
                            "the attachment of {cgroup} is removed: {by} covers it, and its policy applies there"
                        );
                    } else if !yielding {
                        // Owed whatever covers it (an ended scope, a
                        // request that failed).
                        self.yielding.remove(&key);
                    }
                }
                // The cover ended meanwhile (the unit's policy removed, its
                // attachment gone): nothing covers it, so it stays attached
                // and its removal is not tried again.
                None if yielding => {
                    tracing::info!("the attachment of {cgroup} stays: nothing covers it any more");
                }
                None => self.remove_launch(key).await,
            }
        }
        let ended = std::mem::take(&mut self.watch.ended);
        if !ended.is_empty() {
            self.k(move |k| {
                ended.into_iter().for_each(|wd| {
                    k.unwatch(wd);
                })
            })
            .await;
        }
        self.ensure_watches().await;
        let full = std::mem::take(&mut self.launch_all);
        let keys = if full {
            self.launch_dirty.clear();
            self.launch_keys()
        } else {
            std::mem::take(&mut self.launch_dirty)
        };
        self.verify_launch(keys).await;
        if full {
            self.verify_covered().await;
        }
        let unwatched = !self.watch.running || !self.watch.unwatched.is_empty() || !self.watch.unknown.is_empty();
        // What a `unit` group covers is not attached, so not watched: a
        // launch's scope is looked at by the check, and so are the covered
        // applications while their slices' events cannot be relied on.
        let blind = unwatched || !self.watch.refused.is_empty();
        let pending = (unwatched && self.attachments.values().any(Attachment::dynamic))
            || !self.watch.removing.is_empty()
            || !self.covered.is_empty()
            || (blind && self.apps.wants.values().any(|w| w.covered.is_some()));
        if !pending {
            self.sweep = None;
        } else if self.sweep.is_none() {
            self.sweep = Some(Instant::now() + SWEEP);
        }
    }

    /// The check of every launch attachment is due within [`SWEEP`]: work
    /// found after the launch part of a pass (a removal to try again, a
    /// covered scope to look at).
    pub(super) fn arm_sweep(&mut self) {
        if self.sweep.is_none() {
            self.sweep = Some(Instant::now() + SWEEP);
        }
    }

    /// Drops an attachment's watch bookkeeping.
    pub(super) async fn forget_watch(&mut self, key: (Number, u64)) {
        self.watch.unwatched.remove(&key);
        self.watch.unknown.remove(&key);
        self.watch.removing.remove(&key);
        self.yielding.remove(&key);
        self.launch_dirty.remove(&key);
        let Some(wd) = self.watch.of.remove(&key) else {
            return;
        };
        // The last role released unwatches it (R2-5).
        let empty = self.watch.nodes.get_mut(&wd).is_some_and(|w| {
            w.dynamic.remove(&key);
            w.dynamic.is_empty() && w.place.is_none()
        });
        if empty {
            self.watch.nodes.remove(&wd);
            self.unwatch_all(vec![wd]).await;
        }
    }

    /// Watches the parent of each launch attachment not watched yet, then
    /// checks the attachment again by identity (a scope removed before the
    /// watch was added gives no event, C7).
    async fn ensure_watches(&mut self) {
        if !self.watch.running {
            return;
        }
        let keys: Vec<(Number, u64)> = self
            .launch_keys()
            .into_iter()
            .filter(|k| !self.watch.of.contains_key(k) && !self.watch.unwatched.contains(k))
            .collect();
        for key in keys {
            let a = self.attachments[&key].clone();
            let Some(parent) = parent_of(&a.cgroup) else {
                self.watch.unwatched.insert(key);
                continue;
            };
            let parent_path = parent.clone();
            let (pin, path) = (a.pin.clone(), a.cgroup.clone());
            let r = self
                .k(move |k| {
                    let p = k.open(&parent).map_err(|e| match e {
                        OpenError::Io(e) => WatchFail::Other(e.to_string()),
                        _ => WatchFail::Gone,
                    })?;
                    let wd = k.watch(&p).map_err(|e| WatchFail::Other(e.to_string()))?;
                    let still = scope(k, &path, &pin);
                    Ok((wd, p.inode, still))
                })
                .await;
            match r {
                Ok((wd, inode, still)) => {
                    let w = self.watch.nodes.entry(wd).or_default();
                    if w.inode != inode && (!w.dynamic.is_empty() || w.place.is_some()) {
                        // A descriptor given again for another directory:
                        // the former children are verified, its tree role
                        // forgotten.
                        let old = std::mem::take(&mut w.dynamic);
                        if w.place.take().is_some() {
                            let path = std::mem::take(&mut w.path);
                            self.watch.tree.remove(&path);
                        }
                        for c in old {
                            self.watch.of.remove(&c);
                            self.launch_dirty.insert(c);
                        }
                    }
                    let w = self.watch.nodes.entry(wd).or_default();
                    if w.path.is_empty() || w.inode != inode {
                        w.path = parent_path;
                    }
                    w.inode = inode;
                    w.dynamic.insert(key);
                    self.watch.of.insert(key, wd);
                    match still {
                        Scope::Holds => {}
                        Scope::Unknown => {
                            self.watch.unknown.insert(key);
                        }
                        Scope::Ended | Scope::PinGone => {
                            self.launch_dirty.insert(key);
                        }
                    }
                }
                Err(WatchFail::Gone) => {
                    self.launch_dirty.insert(key);
                }
                Err(WatchFail::Other(e)) => {
                    self.watch.unwatched.insert(key);
                    if !self.watch.warned {
                        self.watch.warned = true;
                        tracing::warn!(
                            "a launch scope cannot be watched ({e}; raise fs.inotify.max_user_watches if it says no space): ended scopes are found by a check every minute instead"
                        );
                    }
                }
            }
        }
    }

    /// Verifies launch attachments: each is removed when its recorded path
    /// is absent or holds another control group (F1); an unreadable link
    /// or directory (EACCES included) keeps it.
    pub(super) async fn verify_launch(&mut self, keys: BTreeSet<(Number, u64)>) {
        let items: Vec<((Number, u64), String, PathBuf)> = keys
            .into_iter()
            .filter_map(|key| {
                self.attachments
                    .get(&key)
                    .map(|a| (key, a.cgroup.clone(), a.pin.clone()))
            })
            .collect();
        if items.is_empty() {
            return;
        }
        // One kernel call for all of them (a full reconciliation verifies
        // every launch attachment).
        let verdicts = self
            .k(move |k| {
                items
                    .into_iter()
                    .map(|(key, path, pin)| {
                        let v = scope(k, &path, &pin);
                        // Another incarnation at the same path (a restarted
                        // `app-ID.service`, or one created again during an
                        // overflow): found again, not forgotten (C4, F5).
                        let again = v == Scope::Ended && k.open(&path).is_ok();
                        (key, path, pin, v, again)
                    })
                    .collect::<Vec<_>>()
            })
            .await;
        for (key, path, pin, verdict, again) in verdicts {
            self.watch.unknown.remove(&key);
            match verdict {
                Scope::Holds => {}
                Scope::Unknown => {
                    self.watch.unknown.insert(key);
                }
                Scope::Ended => {
                    tracing::info!("the scope {path} ended: its attachment is removed");
                    let refind = self.attachments.get(&key).is_some_and(|a| {
                        matches!(a.key, GroupKey::Application(_)) || matches!(a.origin, Some(Origin::Followed { .. }))
                    });
                    self.remove_launch(key).await;
                    match place_uid(&path) {
                        Some(uid) if again && refind => {
                            if let Some(w) = self.apps.wants.get_mut(&path) {
                                w.fresh = true;
                                w.in_place = true;
                            }
                            self.refound.push((uid, path));
                            self.again = true;
                        }
                        _ => self.drop_want(&path),
                    }
                }
                Scope::PinGone => {
                    tracing::warn!(
                        "the pin {} of the launch scope {path} was removed by someone else: the scope is attached again",
                        pin.display()
                    );
                    self.reattach_launch(key).await;
                }
            }
        }
    }

    /// The covered launch scopes that ended or were replaced are forgotten
    /// (FR-GRP-1's precedence: shown while they live); an unreadable one is
    /// kept.
    async fn verify_covered(&mut self) {
        if self.covered.is_empty() {
            return;
        }
        let scopes: Vec<(String, u64)> = self.covered.iter().map(|(p, c)| (p.clone(), c.cgroup_id)).collect();
        let ended = self
            .k(move |k| {
                scopes
                    .into_iter()
                    .filter(|(p, id)| match k.open(p) {
                        Ok(o) => !cgroup::designates(o.inode, *id),
                        Err(OpenError::Io(_)) => false,
                        Err(_) => true,
                    })
                    .map(|(p, _)| p)
                    .collect::<Vec<_>>()
            })
            .await;
        for p in ended {
            self.covered.remove(&p);
        }
    }

    /// Removes a launch attachment; one whose pin cannot be removed now is
    /// retried each minute, whatever its scope's state (Codex R4).
    pub(super) async fn remove_launch(&mut self, key: (Number, u64)) {
        self.detach(key).await;
        if self.attachments.contains_key(&key) {
            self.watch.removing.insert(key);
        }
    }

    /// Attaches again a launch scope whose pin someone else removed, after
    /// the same shape check as adoption; one that is not a launch's scope
    /// any more, or cannot be attached, is forgotten, its failure reported.
    async fn reattach_launch(&mut self, key: (Number, u64)) {
        let (Some(a), Some(g)) = (self.attachments.get(&key).cloned(), self.group(key.0).cloned()) else {
            return;
        };
        let own = self.own().await;
        match pid_target(Caller::Root, 0, &a.cgroup, own.as_deref(), &|_| true) {
            Ok(()) => {}
            // PolyWAN's own control group unknown: judged again later.
            Err((ErrorCode::AttachmentFailed, _)) => {
                self.watch.unknown.insert(key);
                return;
            }
            Err(_) => {
                self.forget_attachment(key).await;
                return;
            }
        }
        enum Again {
            Pinned(PathBuf),
            Ended,
            Unknown,
            Unprovable,
            Failed(AttachError),
        }
        let (value, path, number) = (g.value(), a.cgroup.clone(), g.number);
        let r = self
            .k(move |k| {
                // The same incarnation first: never a newer scope at the
                // path marked (Codex R9, R3, R4). With the pin gone no live
                // link proves the identity, so the directory's inode must
                // be the full ID, as on 64-bit kernels (IDs never reused);
                // a 32-bit kernel's inode holds only the low half, which
                // proves nothing without attaching, so no repair there.
                let opened = match k.open(&path) {
                    Ok(o) if o.inode == key.1 => o,
                    Ok(o) if cgroup::designates(o.inode, key.1) => return Again::Unprovable,
                    Err(OpenError::Io(_)) => return Again::Unknown,
                    _ => return Again::Ended,
                };
                match k.attach_held(value, &opened).and_then(|id| k.pin_held(number, id)) {
                    Ok(pin) => Again::Pinned(pin),
                    Err(e) => Again::Failed(e),
                }
            })
            .await;
        match r {
            Again::Pinned(pin) => {
                if let Some(a) = self.attachments.get_mut(&key) {
                    a.pin = pin;
                    // Sockets created while the pin was missing stay
                    // unmarked: attached in place now.
                    a.in_place = true;
                }
                self.write_record().await;
            }
            Again::Ended => self.forget_attachment(key).await,
            Again::Unknown => {
                self.watch.unknown.insert(key);
            }
            Again::Unprovable => {
                let detail = "its pin was removed, and on this kernel PolyWAN cannot prove that the scope is still the one it attached: launch the program again".to_owned();
                self.report(&g, &a.cgroup, AttachmentFailure::KernelError, None, detail);
                self.forget_attachment(key).await;
            }
            Again::Failed(e) => {
                self.report(&g, &a.cgroup, AttachmentFailure::KernelError, e.errno, e.detail);
                self.forget_attachment(key).await;
            }
        }
    }

    /// Removes a waiting pin, saying why.
    pub(super) async fn drop_waiting(&mut self, pin: PathBuf, why: &str) {
        tracing::info!("removing the group pin {}: {why}", pin.display());
        if self.unlink(pin.clone()).await {
            self.waiting.remove(&pin);
        }
    }

    pub(super) fn keep_waiting(&mut self, pin: &Path, why: String) {
        if let Some(w) = self.waiting.get_mut(pin) {
            w.1 = Some(why);
        }
    }

    /// D5: the launch pins found at start, by their record entry's path,
    /// otherwise by the walk.
    pub(super) async fn judge_launch_pins(&mut self) {
        let pins: Vec<(PathBuf, Number, u64)> = self
            .waiting
            .iter()
            .filter(|(p, _)| self.launch_pin(p))
            .filter_map(|(p, (n, _))| match n {
                Name::Group { group, cgroup_id } => Some((p.clone(), *group, *cgroup_id)),
                _ => None,
            })
            .collect();
        let mut unrecorded = Vec::new();
        for (pin, group, id) in pins {
            let key = self.group(group).map(|g| g.key.to_string());
            let recorded = self
                .record
                .get(&(group.get(), id))
                .filter(|e| Some(&e.group) == key.as_ref())
                .cloned();
            match recorded {
                Some(e) => {
                    let path = e.cgroup.clone();
                    self.adopt_launch(pin, group, id, path, Some(e)).await;
                }
                None => unrecorded.push((pin, group, id)),
            }
        }
        if unrecorded.is_empty() {
            return;
        }
        // The links first: a gone or unreadable one needs no walk.
        let paths: Vec<PathBuf> = unrecorded.iter().map(|u| u.0.clone()).collect();
        let inspections = self
            .k(move |k| paths.iter().map(|p| k.inspect(p)).collect::<Vec<_>>())
            .await;
        let mut live = Vec::new();
        for ((pin, group, id), i) in unrecorded.into_iter().zip(inspections) {
            match i {
                Inspection::Gone => {
                    self.waiting.remove(&pin);
                }
                Inspection::Unknown(e) => self.keep_waiting(&pin, e),
                Inspection::Facts(f) if f.cgroup_id.is_some_and(|c| c != 0) => live.push((pin, group, id)),
                Inspection::Facts(_) => self.drop_waiting(pin, "its control group is gone").await,
            }
        }
        if live.is_empty() {
            return;
        }
        let ids: BTreeSet<u64> = live.iter().map(|l| l.2).collect();
        match self.k(move |k| k.find(&ids)).await {
            Ok(found) => {
                for (pin, group, id) in live {
                    match found.get(&id) {
                        Some(path) => self.adopt_launch(pin, group, id, path.clone(), None).await,
                        None => self.drop_waiting(pin, "its control group is gone").await,
                    }
                }
            }
            Err(e) => {
                for (pin, ..) in live {
                    self.keep_waiting(&pin, format!("its control group cannot be found: {e}"));
                }
            }
        }
    }

    /// Adopts the launch pin `pin` when its link designates the control
    /// group at `path`, still a launch's shape and conflicting with no
    /// other group (D5); removes it when the scope is gone or the link is
    /// not PolyWAN's for that group; keeps it when something cannot be
    /// read.
    async fn adopt_launch(
        &mut self,
        pin: PathBuf,
        group: Number,
        id: u64,
        path: String,
        recorded: Option<RecordEntry>,
    ) {
        let Some(g) = self.group(group).cloned() else {
            return;
        };
        let value = g.value();
        let own = self.own().await;
        let (p, pin2) = (path.clone(), pin.clone());
        let (opened, tag, inspection) = self
            .k(move |k| {
                let opened = k.open(&p);
                let tag = k.tag(value);
                let inspection = match &opened {
                    Ok(_) => Some(k.inspect(&pin2)),
                    Err(_) => None,
                };
                (opened, tag, inspection)
            })
            .await;
        match pid_target(Caller::Root, 0, &path, own.as_deref(), &|_| true) {
            Ok(()) => {}
            // PolyWAN's own control group unknown: kept, judged again.
            Err((ErrorCode::AttachmentFailed, m)) => return self.keep_waiting(&pin, m),
            Err(_) => return self.drop_waiting(pin, "its control group is not a launch's").await,
        }
        // An application's: its unit's name still the group's id, below
        // a watched slice of its manager (16 C7).
        if let GroupKey::Application(id) = &g.key
            && !app_shape(&path, id)
        {
            return self
                .drop_waiting(pin, "its control group is not that application's")
                .await;
        }
        let opened = match opened {
            Ok(o) => o,
            Err(OpenError::Io(e)) => return self.keep_waiting(&pin, e.to_string()),
            Err(_) => return self.drop_waiting(pin, "its scope is gone").await,
        };
        let tag = match tag {
            Ok(t) => t,
            Err(e) => return self.keep_waiting(&pin, format!("PolyWAN's program cannot be loaded: {e}")),
        };
        let verdict = match inspection {
            Some(Inspection::Facts(f)) => pins::judge(
                &Name::Group { group, cgroup_id: id },
                &f,
                &Expected {
                    inode: opened.inode,
                    tag,
                },
            ),
            Some(Inspection::Unknown(e)) => return self.keep_waiting(&pin, e),
            Some(Inspection::Gone) | None => {
                self.waiting.remove(&pin);
                return;
            }
        };
        // FR-GRP-1's precedence: a `unit` group's attachment covers it (a
        // pin judged late: at a start no unit is attached yet). The pin is
        // adopted like any other, then removed as a covered attachment is,
        // so that its control group is shown as covered only once the
        // unlink succeeded, and as attached, its removal retried, until
        // then.
        let covered = self.covering(&path);
        let covers = self.unit_covers();
        let taken = self.attachments.values().any(|a| {
            a.group != group
                && cgroup::nested(&a.cgroup, &path)
                && !covers
                    .iter()
                    .any(|(k, p)| *k == a.key && *p == a.cgroup && cgroup::at_or_below(&path, p))
        });
        match verdict {
            Verdict::Adopt if !taken && !self.attachments.contains_key(&(group, id)) => {
                // A launch's data only on a launcher group's attachment
                // and where it is the scope's (16 D6: never an inferred
                // ancestry).
                let origin = recorded
                    .as_ref()
                    .and_then(|r| r.origin.clone())
                    .filter(|o| g.launcher().is_some() && origin_fits(o, &path));
                let cgroup = path.clone();
                self.attachments.insert(
                    (group, id),
                    Attachment {
                        group,
                        key: g.key.clone(),
                        cgroup: path,
                        cgroup_id: id,
                        pin: pin.clone(),
                        in_place: recorded.as_ref().is_some_and(|r| r.in_place),
                        coverage_unknown: recorded.as_ref().is_none_or(|r| r.coverage_unknown),
                        origin,
                        since: recorded.map_or_else(now, |r| r.since),
                    },
                );
                self.waiting.remove(&pin);
                // What kept it waiting is over.
                self.failures.remove(&(group, cgroup));
                match covered {
                    Some((by, _)) => {
                        self.remove_covered((group, id), &by).await;
                    }
                    // A user's recorded launch awaits following again (D6).
                    None => self.follow_adopt((group, id)).await,
                }
            }
            Verdict::Adopt if self.attachments.get(&(group, id)).is_some_and(|a| a.pin == pin) => {
                self.waiting.remove(&pin);
            }
            Verdict::Adopt => {
                self.drop_waiting(pin, "another group's control group nests with it")
                    .await
            }
            Verdict::Remove(why) => self.drop_waiting(pin, why).await,
        }
    }

    /// A launch or `attach NAME --pid` (D3, D4): the conflicts, the
    /// attachment or its reuse, the requester's revalidation.
    pub(super) async fn launch(&mut self, r: Request) -> Outcome {
        let refused = Outcome::Refused;
        let again = if r.pid { "attach it again" } else { "launch again" };
        let key = GroupKey::Launcher(r.name.clone());
        let Some(g) = self.setup.groups.iter().find(|g| g.key == key).cloned() else {
            return refused(
                ErrorCode::UnknownLauncher,
                format!(
                    "no policy of the running configuration names the launcher group {} any more",
                    r.name
                ),
            );
        };
        if !self.setup.usable(&g) {
            return request::unavailable(&g, &self.setup.unavailable_text(), r.pid);
        }
        if !self.started {
            self.start().await;
            if !self.started {
                return refused(
                    ErrorCode::AttachmentFailed,
                    format!(
                        "PolyWAN cannot read its pins directory {} yet (see the daemon's log); {again}",
                        pins::dir().display()
                    ),
                );
            }
        }
        // PolyWAN's own control group before anything is judged: one that
        // holds it is never attached and covers nothing (decision 40 (c)).
        self.own().await;
        // Pins found at the start are judged first, never doubled.
        if self.waiting.keys().any(|p| self.launch_pin(p)) {
            self.judge_launch_pins().await;
        }
        let mut opened = r.opened;
        let path = opened.path.clone();
        // A `unit` group's attachment covers the control group (FR-GRP-1's
        // precedence): its policy applies there, so the request is refused
        // before anything is attached. A unit that is not attached (not
        // resolved yet, failing, waiting for its retry) covers nothing: the
        // request goes on under its launcher group.
        if let Some((by, cgroup)) = self.covering(&path) {
            return refused(
                ErrorCode::CoveredByUnit,
                covered_text(&r.name, &by, &cgroup, &path, r.pid),
            );
        }
        // A pin of this group found at the start on this control group or
        // one around it is judged before anything is attached there: never
        // a second attachment of the group (S7a). Another group's waiting
        // pin is no obstacle: a `unit` group's is no precedence until it is
        // adopted and verified, which costs it nothing (its pin is adopted
        // whatever yields to it, then that is removed).
        match self.waiting_around_held(g.number, &path, Some(opened.inode)).await {
            Ok(false) => {}
            Ok(true) => {
                return refused(
                    ErrorCode::AttachmentFailed,
                    format!(
                        "an attachment of {path} or of a control group around it, found at PolyWAN's start, cannot be judged yet (see polywan status); {again}"
                    ),
                );
            }
            Err(OpenError::Io(e)) => {
                return refused(
                    ErrorCode::AttachmentFailed,
                    format!("a control group around {path} cannot be opened ({e}); {again}"),
                );
            }
            Err(_) => {
                return refused(
                    ErrorCode::TargetChanged,
                    format!("{path} ended before it could be attached; {again}"),
                );
            }
        }
        // Another group's attachment: a launch's is verified first, it may
        // have ended (F3).
        match self.nesting_other(g.number, &path).await {
            None => {}
            Some(apps::Nesting::Covered { by, cgroup }) => {
                return refused(
                    ErrorCode::CoveredByUnit,
                    covered_text(&r.name, &by, &cgroup, &path, r.pid),
                );
            }
            Some(apps::Nesting::Conflict { with, with_cgroup: cg }) => {
                let how = if cg == path { "is" } else { "nests with" };
                return refused(
                    ErrorCode::InvalidScope,
                    format!("start the program in a scope of its own: {path} {how} {cg}, which belongs to {with}"),
                );
            }
        }
        let existing = self
            .attachments
            .iter()
            .find(|(_, a)| a.group == g.number && a.cgroup == path)
            .map(|(k, a)| (*k, a.pin.clone()));
        let mut reused = None;
        if let Some((key, pin)) = existing {
            let p = path.clone();
            let (inspection, current, o) = self
                .k(move |k| {
                    let current = k.open(&p).map(|c| c.inode);
                    (k.inspect(&pin), current, opened)
                })
                .await;
            opened = o;
            // The request's control group must still be the one at its
            // path: a stale request never judges, let alone removes, the
            // attachment of a newer incarnation.
            match current {
                Ok(inode) if inode == opened.inode => {}
                Err(OpenError::Io(e)) => {
                    return refused(
                        ErrorCode::AttachmentFailed,
                        format!("{path} cannot be opened ({e}); {again}"),
                    );
                }
                _ => {
                    return refused(
                        ErrorCode::TargetChanged,
                        format!("{path} ended or was replaced before it could be attached; {again}"),
                    );
                }
            }
            match inspection {
                Inspection::Facts(f) if f.cgroup_id.is_some_and(|id| cgroup::designates(opened.inode, id)) => {
                    reused = Some(key);
                }
                Inspection::Unknown(_) => {
                    return refused(
                        ErrorCode::AttachmentFailed,
                        format!("the attachment of {path} cannot be inspected now (see polywan status); {again}"),
                    );
                }
                Inspection::Facts(_) | Inspection::Gone => {
                    // A former incarnation's: removed first, never doubled.
                    self.remove_launch(key).await;
                    if self.attachments.contains_key(&key) {
                        return refused(
                            ErrorCode::AttachmentFailed,
                            format!(
                                "an earlier attachment of {path} could not be removed (see the daemon's log); {again}"
                            ),
                        );
                    }
                }
            }
        }
        let mut fresh = None;
        if reused.is_none() {
            // Ended dynamic attachments free their place first (F3).
            if let Some(detail) = self.dynamic_capacity(&path, false, true).await {
                self.report(&g, &path, AttachmentFailure::Capacity, None, detail.clone());
                return refused(ErrorCode::AttachmentFailed, format!("{detail}; {again} later"));
            }
            if Instant::now() >= r.attach_by {
                return refused(
                    ErrorCode::AttachmentFailed,
                    format!("no time was left for the attachment within the request's deadline; {again}"),
                );
            }
            let value = g.value();
            let (attached, o) = self.k(move |k| (k.attach_held(value, &opened), opened)).await;
            opened = o;
            let id = match attached {
                Ok(id) => id,
                Err(e) => {
                    let detail = e.detail.clone();
                    self.report(&g, &path, AttachmentFailure::KernelError, e.errno, e.detail);
                    return refused(
                        ErrorCode::AttachmentFailed,
                        format!("the kernel refused the attachment ({detail}); {again}"),
                    );
                }
            };
            let key = (g.number, id);
            let exists = self.attachments.contains_key(&key);
            if exists {
                // Not expected: cgroup v2 renames no directory, so a control
                // group has one path, whose attachment was judged above.
                self.k(K::drop_held).await;
                tracing::warn!("{path} is attached to {} under another path", g.key);
                return refused(
                    ErrorCode::AttachmentFailed,
                    format!("{path} is already attached under another path (see the daemon's log); {again}"),
                );
            } else {
                // Recorded before it is pinned, so that a crash leaves no
                // pin without its record (D5); a record that cannot be
                // written is retried, and the walk covers the window.
                self.attachments.insert(
                    key,
                    Attachment {
                        group: g.number,
                        key: g.key.clone(),
                        cgroup: path.clone(),
                        cgroup_id: id,
                        pin: pins::group_pin(g.number, id),
                        in_place: r.pid,
                        coverage_unknown: false,
                        since: now(),
                        origin: Some(if r.pid {
                            Origin::Pid
                        } else {
                            Origin::Launch {
                                uid: r.uid,
                                manager: manager_of(r.uid),
                                pid: r.target.pid,
                                start_time: r.target.start,
                            }
                        }),
                    },
                );
                // The answer's `record_written` is `recorded` after it (C7).
                self.write_record().await;
                let number = g.number;
                if let Err(e) = self.k(move |k| k.pin_held(number, id)).await {
                    self.forget_attachment(key).await;
                    self.write_record().await;
                    let detail = e.detail.clone();
                    self.report(&g, &path, AttachmentFailure::KernelError, e.errno, e.detail);
                    return refused(
                        ErrorCode::AttachmentFailed,
                        format!("the attachment could not be pinned ({detail}); {again}"),
                    );
                }
                fresh = Some(key);
            }
        }
        // The requester revalidated: the same process, still in the same
        // control group (by path and, the original held open, by identity),
        // and for `--pid` still of the same user (C5).
        let (target, uid, pid_form, p) = (r.target, r.uid, r.pid, path.clone());
        let still = self
            .k(move |k| {
                let same = target.cgroup().as_deref() == Some(p.as_str());
                let owner = !pid_form || target.uid() == Some(uid);
                let identity = k.open(&p).is_ok_and(|o| o.inode == opened.inode);
                same && owner && identity
            })
            .await;
        if still && let Some(key) = reused {
            // Wanted again by a valid request: a removal pending since an
            // earlier request failed is cancelled (Codex R8).
            self.watch.removing.remove(&key);
        }
        if !still {
            if let Some(key) = fresh {
                // The request's own attachment goes with it (F7).
                self.remove_launch(key).await;
            }
            let who = if r.pid {
                format!("process {} ended, changed owner or left {path}", target.pid)
            } else {
                format!("the launcher ended or left its scope {path}")
            };
            return refused(
                ErrorCode::TargetChanged,
                format!("{who} before the attachment was acknowledged; {again}"),
            );
        }
        let key = reused.or(fresh).expect("attached or reused");
        // A user's launch awaits following (16 D6).
        self.follow_admit(key).await;
        if self.recorded(key) {
            Outcome::Attached
        } else {
            Outcome::AttachedUnrecorded
        }
    }

    /// Whether the record last written holds the attachment `key` as it
    /// is now.
    fn recorded(&self, key: (Number, u64)) -> bool {
        let Some(a) = self.attachments.get(&key) else {
            return false;
        };
        self.record_written.as_ref().is_some_and(|r| {
            r.attachments
                .iter()
                .any(|e| e.number == key.0.get() && e.cgroup_id == key.1 && e.origin == a.origin)
        })
    }

    /// Launches whose following cannot continue after a restart (16 D6):
    /// unrecorded ones (shown at once, ended by a later write) and those
    /// adopted without their data; `--pid`, followed and root's never
    /// await following.
    pub(super) fn not_followable(&self) -> Vec<NotFollowable> {
        // The record as written, indexed once (not one scan per launch).
        let written: BTreeMap<_, _> = self
            .record_written
            .iter()
            .flat_map(|r| r.attachments.iter().map(|e| ((e.number, e.cgroup_id), &e.origin)))
            .collect();
        self.attachments
            .iter()
            .filter(|(_, a)| matches!(a.key, GroupKey::Launcher(_)))
            .filter_map(|(k, a)| {
                let reason = match &a.origin {
                    Some(Origin::Launch { uid: 0, .. } | Origin::Pid | Origin::Followed { .. }) => return None,
                    Some(Origin::Launch { .. }) if self.follow.unadmitted.contains(k) => NotFollowableReason::Bound,
                    Some(Origin::Launch { .. }) if written.get(&(k.0.get(), k.1)) == Some(&&a.origin) => return None,
                    Some(Origin::Launch { .. }) => NotFollowableReason::Unrecorded,
                    None => NotFollowableReason::RecordMissing,
                };
                Some(NotFollowable {
                    group: a.key.clone(),
                    cgroup: a.cgroup.clone(),
                    reason,
                })
            })
            .collect()
    }
}

/// The manager a launch of `uid` asks for its scope (FR-GRP-5's record).
fn manager_of(uid: u32) -> String {
    if uid == 0 {
        "system".to_owned()
    } else {
        super::super::launch::user_manager(uid)
    }
}

/// Whether a recorded origin fits the scope at `path` (16 D6): a launch's
/// uid and manager are the scope's.
fn origin_fits(o: &Origin, path: &str) -> bool {
    match o {
        Origin::Launch { uid, manager, .. } => {
            *manager == manager_of(*uid) && (place_uid(path) == Some(*uid) || (*uid == 0 && place_uid(path).is_none()))
        }
        Origin::Pid | Origin::Followed { .. } => true,
    }
}
