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

use super::super::apps::{self as names, App, Parsed};
use super::super::launch::{Caller, pid_target};
use super::*;
use crate::doc::ErrorCode;

/// Application attachments per uid (C2).
pub const PER_UID: usize = 256;
/// Launch, `--pid` and followed attachments per uid (L2).
pub const LAUNCHES_PER_UID: usize = 256;
/// Launch, `--pid`, followed and application attachments together (R2-3).
pub const DYNAMIC: usize = CAPACITY - 512;
/// Wanted units kept per uid (C2): the others are found again by a walk
/// once places free up.
pub const WANTS_PER_UID: usize = 2 * PER_UID;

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
    /// Uids that had more wanted units than [`WANTS_PER_UID`]: a walk is
    /// due when one of theirs ends.
    pub overflowed: BTreeSet<u32>,
}

/// The application a unit's name gives, if any.
pub fn parse_unit(name: &str) -> Option<App> {
    match names::parse(name) {
        Parsed::App(a) => Some(a),
        _ => None,
    }
}

impl<K: Kernel> Task<K> {
    /// The usable `application` group with this id.
    pub(super) fn app_group(&self, id: &str) -> Option<&GroupSpec> {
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
        let mut per: BTreeMap<u32, usize> = BTreeMap::new();
        for w in self.apps.wants.values() {
            *per.entry(w.uid).or_default() += 1;
        }
        for (uid, path, fresh) in units {
            let Some(app) = launch::last_component(&path).and_then(parse_unit) else {
                continue;
            };
            let Some(g) = self.app_group(&app.id) else {
                continue;
            };
            let group = g.number;
            if self.apps.wants.contains_key(&path) {
                continue;
            }
            let n = per.entry(uid).or_default();
            if *n >= WANTS_PER_UID {
                if self.apps.overflowed.insert(uid) {
                    tracing::warn!(
                        "user {uid} runs more than {WANTS_PER_UID} units of configured applications: the others are attached when places free up"
                    );
                }
                continue;
            }
            *n += 1;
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

    /// The application attachments by group and path.
    fn app_attached(&self) -> BTreeSet<(Number, String)> {
        self.attachments
            .values()
            .filter(|a| matches!(a.key, GroupKey::Application(_)))
            .map(|a| (a.group, a.cgroup.clone()))
            .collect()
    }

    /// Attaches the wanted units not attached yet: new ones at once, failed
    /// ones at the retry.
    pub(super) async fn attach_apps(&mut self) {
        if self.apps.wants.is_empty() {
            return;
        }
        let attached = self.app_attached();
        let todo: Vec<(String, Want)> = self
            .apps
            .wants
            .iter()
            .filter(|(p, w)| !attached.contains(&(w.group, (*p).clone())) && (w.fresh || self.retry.is_none()))
            .map(|(p, w)| (p.clone(), w.clone()))
            .collect();
        // Ended dynamic attachments reclaimed at most once (R2-3).
        let mut reclaimed = false;
        for (path, want) in todo {
            if let Some(w) = self.apps.wants.get_mut(&path) {
                w.fresh = false;
            }
            self.attach_app(&path, &want, &mut reclaimed).await;
        }
        let attached = self.app_attached();
        if self
            .apps
            .wants
            .iter()
            .any(|(p, w)| !attached.contains(&(w.group, p.clone())))
        {
            self.schedule_retry();
        }
    }

    /// Forgets a wanted unit that ended, with its failures and conflict; a
    /// uid that had more is walked again (C2).
    pub(super) fn drop_want(&mut self, path: &str) {
        if let Some(w) = self.apps.wants.remove(path) {
            self.failures.remove(&(w.group, path.to_owned()));
            if self.apps.overflowed.remove(&w.uid) {
                // Rate-limited as an overflow's walk.
                self.watch.overflowed();
            }
        }
        self.apps.conflicts.remove(path);
    }

    /// No `application` group is usable: nothing is wanted.
    pub(super) fn clear_apps(&mut self) {
        let wants = std::mem::take(&mut self.apps.wants);
        for (path, w) in wants {
            self.failures.remove(&(w.group, path));
        }
        self.apps = Apps::default();
    }

    async fn attach_app(&mut self, path: &str, want: &Want, reclaimed: &mut bool) {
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
            Err(_) => return self.drop_want(path),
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
        if let Some((with, with_cgroup)) = self.nesting_other(g.number, path).await {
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
        if let Some(detail) = self
            .dynamic_capacity(path, true, !std::mem::replace(reclaimed, true))
            .await
        {
            return self.fail(&g, path, AttachmentFailure::Capacity, None, detail);
        }
        if self.attach_at(&g, path, want.in_place).await.is_err() {
            // Gone meanwhile: forgotten, not a failure.
            let p = path.to_owned();
            if self.k(move |k| gone(k, &p)).await {
                self.drop_want(path);
            }
        }
    }

    /// Another group's attachment or resolved control group that is the
    /// control group at `path` or nests with it (FR-GRP-1); a dynamic
    /// attachment is verified first, it may have ended (15 F3).
    pub(super) async fn nesting_other(&mut self, number: Number, path: &str) -> Option<(GroupKey, String)> {
        let nested: BTreeSet<(Number, u64)> = self
            .attachments
            .iter()
            .filter(|(_, a)| a.group != number && a.dynamic() && cgroup::nested(&a.cgroup, path))
            .map(|(k, _)| *k)
            .collect();
        self.verify_launch(nested).await;
        self.attachments
            .values()
            .find(|a| a.group != number && cgroup::nested(&a.cgroup, path))
            .map(|a| (a.key.clone(), a.cgroup.clone()))
            .or_else(|| {
                self.setup
                    .groups
                    .iter()
                    .filter(|o| o.number != number && self.setup.usable(o))
                    .find_map(|o| {
                        self.resolved(o)
                            .filter(|p| cgroup::nested(p, path))
                            .map(|p| (o.key.clone(), p))
                    })
            })
    }

    /// Whether a pin found at the start and not judged yet may designate
    /// the control group at `path` or one around it.
    pub(super) async fn waiting_around(&mut self, path: &str) -> Result<bool, OpenError> {
        self.waiting_around_held(path, None).await
    }

    /// [`Self::waiting_around`], the control group at `path` being `held`
    /// (its inode) when the caller holds it open: a request's own
    /// descriptor, never what is at the path now (15's stale requests).
    pub(super) async fn waiting_around_held(&mut self, path: &str, held: Option<u64>) -> Result<bool, OpenError> {
        let waiting: Vec<u64> = self
            .waiting
            .values()
            .filter_map(|(n, _)| match n {
                Name::Group { cgroup_id, .. } => Some(*cgroup_id),
                _ => None,
            })
            .collect();
        // A request holds its control group: nothing to open when no pin
        // waits. Otherwise the control group is opened anyway, which also
        // says whether it still exists.
        if waiting.is_empty() && held.is_some() {
            return Ok(false);
        }
        let p = path.to_owned();
        let inodes = self
            .k(move |k| {
                let mut v = vec![match held {
                    Some(i) => i,
                    None => k.open(&p)?.inode,
                }];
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

    /// The dynamic attachments' bounds (R2-3, C2) for one more at `path`
    /// (`app`: an application's): `None` while it fits, also within its
    /// user's bound ([`PER_UID`] application scopes, [`LAUNCHES_PER_UID`]
    /// launch, `--pid` and followed ones, L2); with `reclaim`, ended dynamic
    /// attachments free their place first.
    pub(super) async fn dynamic_capacity(&mut self, path: &str, app: bool, reclaim: bool) -> Option<String> {
        let uid = launch::place_uid(path).filter(|u| app || *u != 0);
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
            let uid = uid?;
            let mine = t
                .attachments
                .values()
                .filter(|a| {
                    a.dynamic()
                        && matches!(a.key, GroupKey::Application(_)) == app
                        && launch::place_uid(&a.cgroup) == Some(uid)
                })
                .count();
            if app {
                (mine >= PER_UID).then(|| format!("user {uid} has {PER_UID} application scopes attached"))
            } else {
                (mine >= LAUNCHES_PER_UID)
                    .then(|| format!("user {uid} has {LAUNCHES_PER_UID} scopes of launches attached"))
            }
        };
        // Fits: `None` at once; otherwise the ended ones verified first.
        over(self)?;
        if !reclaim {
            return over(self);
        }
        let keys = self.launch_keys();
        self.verify_launch(keys).await;
        over(self)
    }
}
