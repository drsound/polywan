//! The groups task's `application` attachments (FR-GRP-4, design note 16
//! D4, C2, C4, R2-3, R2-6).
//!
//! A unit the tree finds or sees created whose name parses (D3) to the id
//! of a usable `application` group is **wanted** by that group, and
//! attached through its opened directory with the boundary of `attach
//! NAME --pid` for its uid (a `.scope` or `.service` directly below a slice
//! of that uid's own manager, never PolyWAN's own control group) and the
//! conflict rules: an existing attachment stays and the newcomer is shown
//! as `group_conflict` naming both (FR-GRP-1, R2-6). A unit seen at its
//! creation is attached before its process arrives (N2); one found by a
//! walk ran before, its older sockets unmarked (`in_place`).
//!
//! The attachment is an ordinary dynamic one (pinned, recorded with its
//! path, verified by its parent's `IN_DELETE`, adopted at a start by its
//! record's path). A failure is reported once and retried with FR-REC-5's
//! backoff while the unit lives (FR-GRP-1: the configuration's, not a
//! request's). Bounds (C2, R2-3): [`PER_UID`] application attachments per
//! uid, and the dynamic attachments together at most [`DYNAMIC`], so that
//! `unit` groups keep [`CAPACITY`]` - `[`DYNAMIC`] places.

use super::super::apps::{self as names, Parsed};
use super::super::launch::{Caller, pid_target};
use super::*;
use crate::doc::ErrorCode;

/// Application attachments per uid (C2).
pub const PER_UID: usize = 256;
/// Launch, `--pid`, followed and application attachments together (R2-3).
pub const DYNAMIC: usize = CAPACITY - 512;

/// A unit an `application` group wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Want {
    pub uid: u32,
    pub group: Number,
    /// Found by a walk: its processes may have run before.
    pub in_place: bool,
    /// Not attempted yet (attempted at once, not at the retry).
    pub fresh: bool,
}

/// The applications' bookkeeping.
#[derive(Debug, Default)]
pub struct Apps {
    /// By the unit's path.
    pub wants: BTreeMap<String, Want>,
    /// Wanted units whose attachment would nest with another group's.
    pub conflicts: BTreeMap<String, Conflict>,
    /// The `application` ids of the last pass: a new one walks the tree.
    pub ids: BTreeSet<String>,
}

impl<K: Kernel> Task<K> {
    /// The usable `application` group with this id.
    fn app_group(&self, id: &str) -> Option<&GroupSpec> {
        self.setup
            .groups
            .iter()
            .find(|g| matches!(&g.key, GroupKey::Application(a) if a == id) && self.setup.usable(g))
    }

    /// A reload that adds an `application` id walks the tree (D4: the
    /// units running then attached in place); one that removes it drops
    /// its wants (its attachments go with the group, as any group's).
    pub(super) fn app_ids_changed(&mut self) -> bool {
        let ids: BTreeSet<String> = self
            .setup
            .groups
            .iter()
            .filter(|g| self.setup.usable(g))
            .filter_map(|g| match &g.key {
                GroupKey::Application(a) => Some(a.clone()),
                _ => None,
            })
            .collect();
        let added = ids.iter().any(|i| !self.apps.ids.contains(i));
        if ids != self.apps.ids {
            let numbers: BTreeSet<Number> = ids.iter().filter_map(|i| self.app_group(i)).map(|g| g.number).collect();
            self.apps.wants.retain(|_, w| numbers.contains(&w.group));
            self.apps.conflicts.retain(|p, _| self.apps.wants.contains_key(p));
            self.apps.ids = ids;
        }
        added
    }

    /// The units the tree found (`fresh`: seen at their creation), each a
    /// path below a watched slice of the uid's manager.
    pub(super) async fn found_units(&mut self, units: Vec<(u32, String, bool)>) {
        for (uid, path, fresh) in units {
            let Some(name) = launch::last_component(&path) else {
                continue;
            };
            let Parsed::App(app) = names::parse(name) else {
                continue;
            };
            let Some(g) = self.app_group(&app.id) else {
                continue;
            };
            let group = g.number;
            if self.apps.wants.contains_key(&path) {
                continue;
            }
            self.apps.wants.insert(
                path,
                Want {
                    uid,
                    group,
                    in_place: !fresh,
                    fresh: true,
                },
            );
        }
    }

    /// A wanted unit's directory was announced removed: judged at the
    /// next attempt.
    pub(super) fn app_removed(&mut self, path: &str) {
        if let Some(w) = self.apps.wants.get_mut(path) {
            w.fresh = true;
        }
    }

    /// Attaches the wanted units not attached yet: new ones at once, failed
    /// ones at the retry.
    pub(super) async fn attach_apps(&mut self) {
        let todo: Vec<(String, Want)> = self
            .apps
            .wants
            .iter()
            .filter(|(p, w)| {
                !self.attachments.values().any(|a| a.group == w.group && &a.cgroup == *p)
                    && (w.fresh || self.retry.is_none())
            })
            .map(|(p, w)| (p.clone(), w.clone()))
            .collect();
        for (path, want) in todo {
            if let Some(w) = self.apps.wants.get_mut(&path) {
                w.fresh = false;
            }
            self.attach_app(&path, &want).await;
        }
        if self
            .apps
            .wants
            .iter()
            .any(|(p, w)| !self.attachments.values().any(|a| a.group == w.group && &a.cgroup == p))
        {
            self.schedule_retry();
        }
    }

    /// Forgets a wanted unit that ended, with its failures and conflict.
    pub(super) fn drop_want(&mut self, path: &str) {
        if let Some(w) = self.apps.wants.remove(path) {
            self.failures.remove(&(w.group, path.to_owned()));
        }
        self.apps.conflicts.remove(path);
    }

    async fn attach_app(&mut self, path: &str, want: &Want) {
        let Some(g) = self.group(want.group).cloned() else {
            return;
        };
        self.apps.conflicts.remove(path);
        let own = self.own().await;
        match pid_target(Caller::User(want.uid), want.uid, path, own.as_deref(), &|_| true) {
            Ok(()) => {}
            // PolyWAN's own control group unknown: failed, retried.
            Err((ErrorCode::AttachmentFailed, m)) => {
                return self.fail(&g, path, AttachmentFailure::KernelError, None, m);
            }
            // Not a unit of that user's manager (or PolyWAN's own): never.
            Err(_) => {
                self.apps.wants.remove(path);
                return;
            }
        }
        // The unit still there, and no pin found at the start that may
        // hold it or a control group around it (C4, 15's Fable R1).
        match self.waiting_around(path).await {
            Ok(false) => {}
            Ok(true) => {
                let detail = "an attachment found at PolyWAN's start, not judged yet, may hold it".to_owned();
                return self.fail(&g, path, AttachmentFailure::KernelError, None, detail);
            }
            Err(OpenError::Io(e)) => {
                return self.fail(
                    &g,
                    path,
                    AttachmentFailure::KernelError,
                    e.raw_os_error(),
                    e.to_string(),
                );
            }
            Err(_) => return self.drop_want(path),
        }
        // Another group's attachment: a dynamic one is verified first (it
        // may have ended).
        let nested: BTreeSet<(Number, u64)> = self
            .attachments
            .iter()
            .filter(|(_, a)| a.group != g.number && a.dynamic() && cgroup::nested(&a.cgroup, path))
            .map(|(k, _)| *k)
            .collect();
        self.verify_launch(nested).await;
        let other = self
            .attachments
            .values()
            .find(|a| a.group != g.number && cgroup::nested(&a.cgroup, path))
            .map(|a| (a.key.clone(), a.cgroup.clone()))
            .or_else(|| {
                self.setup
                    .groups
                    .iter()
                    .filter(|o| o.number != g.number && self.setup.usable(o))
                    .find_map(|o| match self.resolution(o) {
                        Some(Ok(Some(p))) if cgroup::nested(&p, path) => Some((o.key.clone(), p)),
                        _ => None,
                    })
            });
        if let Some((with, with_cgroup)) = other {
            self.apps.conflicts.insert(
                path.to_owned(),
                Conflict {
                    group: g.key.clone(),
                    cgroup: path.to_owned(),
                    with,
                    with_cgroup,
                },
            );
            let detail = "nested with another group's control group".to_owned();
            return self.fail(&g, path, AttachmentFailure::GroupConflict, None, detail);
        }
        if let Some(detail) = self.dynamic_capacity(Some(want.uid)).await {
            return self.fail(&g, path, AttachmentFailure::Capacity, None, detail);
        }
        if self.attach_at(&g, path, want.in_place).await.is_err() {
            // Gone meanwhile: forgotten, not a failure.
            let p = path.to_owned();
            if matches!(
                self.k(move |k| k.open(&p).map(drop)).await,
                Err(OpenError::Gone | OpenError::BadPath)
            ) {
                self.drop_want(path);
            }
        }
    }

    /// Whether a pin found at the start and not judged yet may designate
    /// the control group at `path` or one around it.
    pub(super) async fn waiting_around(&mut self, path: &str) -> Result<bool, OpenError> {
        let waiting: Vec<u64> = self
            .waiting
            .values()
            .filter_map(|(n, _)| match n {
                Name::Group { cgroup_id, .. } => Some(*cgroup_id),
                _ => None,
            })
            .collect();
        let p = path.to_owned();
        let inodes = self
            .k(move |k| {
                let mut v = vec![k.open(&p)?.inode];
                for a in launch::ancestors(&p) {
                    v.push(k.open(&a)?.inode);
                }
                Ok::<_, OpenError>(v)
            })
            .await?;
        Ok(waiting
            .iter()
            .any(|id| inodes.iter().any(|i| cgroup::designates(*i, *id))))
    }

    /// The dynamic attachments' bounds (R2-3, C2): `None` while another
    /// fits (for `uid`'s applications also its own bound); ended dynamic
    /// attachments free their place first.
    pub(super) async fn dynamic_capacity(&mut self, app_uid: Option<u32>) -> Option<String> {
        let over = |t: &Self| {
            let dynamic = t.attachments.values().filter(|a| a.dynamic()).count();
            if t.attachments.len() >= CAPACITY {
                return Some(format!("at most {CAPACITY} control groups are attached at once"));
            }
            if dynamic >= DYNAMIC {
                return Some(format!(
                    "at most {DYNAMIC} scopes of launches and applications are attached at once"
                ));
            }
            let uid = app_uid?;
            let mine = t
                .attachments
                .values()
                .filter(|a| matches!(a.key, GroupKey::Application(_)) && launch::place_uid(&a.cgroup) == Some(uid))
                .count();
            (mine >= PER_UID).then(|| format!("user {uid} has {PER_UID} application scopes attached"))
        };
        // Fits: `None` at once; otherwise the ended ones verified first.
        over(self)?;
        let keys = self.launch_keys();
        self.verify_launch(keys).await;
        over(self)
    }
}
