//! The groups task's following (FR-GRP-5, design note 16 D5–D7, C5, C6,
//! R2-2..R2-5).
//!
//! - **Launches.** A user's launch (`polywan launch`, never `--pid` nor
//!   root's) is retained from its acknowledgement, or from its adoption
//!   at a start, with its launched process (PID and exact start time) and
//!   its launch scope. It **awaits following** for [`AWAIT`] or while its
//!   scope lives, whichever is longer; its data is kept that long, while
//!   the launched process lives (it may move again) and [`GRACE`] after
//!   its scope is gone (N3: the scope can go before the moved one fills).
//!   Bounds: [`RETAIN_PER_UID`] per uid, [`RETAIN`] in all; a launch
//!   refused by them is shown as not followable (R2-2).
//! - **Candidates.** A scope the tree finds below a watched slice whose
//!   name names a PID (`app-ID-PID.scope`) or is Snap's, of a uid with a
//!   retained launch. Its `cgroup.events` is watched before its population
//!   is read (R2-4); it is judged when populated: at that file's change,
//!   at rechecks [`RECHECKS`] after it was found (N2: 7 to 12 ms usually)
//!   and, when it cannot be watched or its judgement was unresolved, every
//!   [`RECONCILE`]. An empty candidate is never dropped for good (C5).
//!   Bounds: [`CANDIDATES_PER_UID`] per uid, [`CANDIDATES`] in all; the
//!   oldest empty one yields its place, and a uid that lost one is walked
//!   again when a place frees up (R2-3).
//! - **The proof (D5, C6).** Within one inspection: the scope's PID (Snap:
//!   each of its processes) is in the scope, of the launch's uid, started
//!   no earlier than the launch, and is the launched process (PID and
//!   exact start time) or has an ancestor in the launch scope, that scope
//!   still the launch's incarnation (its pin designating the directory
//!   held open). Ancestors are walked by `(PID, start, PPID)`, each child
//!   read again after its parent, start times monotone (launch ≤ ancestor
//!   ≤ child); a walk longer than [`STEPS`] is unresolved, not a disproof.
//!   Only the launch scope counts, never a scope followed from it.
//! - **Outcomes (D7, owner's (c)).** A proven scope is attached to the
//!   launch's group (an attachment of its own, recorded as followed, in
//!   place: its processes ran before), the named process checked again
//!   after the attachment and a fresh attachment removed when it changed.
//!   A proven chain that cannot be followed (another group's attachment,
//!   capacity, the kernel's refusal) is `launch_not_followed`, naming the
//!   scope, and tried again with FR-REC-5's backoff while the scope and
//!   the launch's data last (FR-GRP-1: following is no request); an unproven one is an `unmatched_scope` for [`UNMATCHED_FOR`]
//!   while a launch of its uid awaits following and its process started
//!   after that launch, never attributed. Bounds: [`REPORTS_PER_UID`] per
//!   uid and [`REPORTS`] in all, the oldest dropped.

use super::super::apps::{self as names, App, Parsed};
use super::super::launch::{Caller, pid_target};
use super::launch::{Scope, scope};
use super::*;
use crate::doc::ErrorCode;

/// A launch awaits following at least this long (D6).
pub const AWAIT: Duration = Duration::from_secs(60);
/// A launch's data is kept this long after its scope is gone (N3).
pub const GRACE: Duration = Duration::from_secs(5);
/// Retained launches per uid and in all (R2-2).
pub const RETAIN_PER_UID: usize = 256;
pub const RETAIN: usize = 1024;
/// Candidates per uid and in all (C2).
pub const CANDIDATES_PER_UID: usize = 64;
pub const CANDIDATES: usize = 1024;
/// An unmatched scope is shown this long (FR-GRP-5).
pub const UNMATCHED_FOR: Duration = Duration::from_secs(600);
/// Reports per uid and in all (C2, R2-3).
pub const REPORTS_PER_UID: usize = 32;
pub const REPORTS: usize = 256;
/// The longest ancestor walk (C6).
pub const STEPS: usize = 64;
/// The rechecks of a candidate after it was found, in milliseconds (D5).
pub const RECHECKS: [u64; 5] = [5, 20, 100, 500, 2000];
/// The judgement of unwatched or unresolved candidates (C5).
pub const RECONCILE: Duration = Duration::from_secs(2);
/// The pruning of retained data (R2-2).
const PRUNE: Duration = Duration::from_secs(30);
/// A Snap scope's processes tested, at most.
const SCOPE_PROCS: usize = 64;
/// Reported failures of dynamic groups checked per pruning (R2-2).
const PRUNE_REPORTED: usize = 256;

/// A retained launch (D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub uid: u32,
    pub pid: u32,
    pub start: u64,
    /// Its launch scope.
    pub scope: String,
    /// Acknowledged, or adopted at a start.
    pub since: Instant,
    /// When its launch attachment was first found gone.
    pub gone: Option<Instant>,
}

/// A scope following judges (D5).
#[derive(Clone, Debug)]
pub struct Candidate {
    pub uid: u32,
    pub app: App,
    /// Its directory's inode when found: a scope created again at its
    /// path is another candidate (R2-5).
    pub inode: u64,
    pub first: Instant,
    /// The next recheck in [`RECHECKS`].
    step: usize,
    pub next: Option<Instant>,
    /// To judge at the next pass.
    pub due: bool,
    /// Its `cgroup.events` watch.
    pub wd: Option<i32>,
    /// The retry's backoff after a proven chain failed to be followed.
    pub backoff: Duration,
}

/// A scope following reports (D7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Report {
    /// Proven the launch's, not followed.
    NotFollowed {
        launch: (Number, u64),
        launch_scope: String,
        pid: u32,
        reason: NotFollowedReason,
    },
    /// No launch explains it.
    Unmatched { pid: Option<u32> },
}

#[derive(Clone, Debug)]
struct Reported {
    uid: u32,
    report: Report,
    at: Instant,
}

/// Following's bookkeeping.
#[derive(Debug, Default)]
pub struct Follow {
    /// By the launch attachment's key.
    pub launches: BTreeMap<(Number, u64), Launch>,
    /// Launches refused by the bounds (`launch_not_followable`).
    pub unadmitted: BTreeSet<(Number, u64)>,
    /// By the scope's path.
    pub candidates: BTreeMap<String, Candidate>,
    /// Candidates' `cgroup.events` watches.
    files: BTreeMap<i32, String>,
    /// By the scope's path.
    reports: BTreeMap<String, Reported>,
    /// Scopes reported, to check for their end.
    check: BTreeSet<String>,
    /// Uids that lost a candidate to the bounds.
    rescan: BTreeSet<u32>,
    prune_at: Option<Instant>,
    /// The pruning is due.
    prune_due: bool,
    /// File watches to remove.
    unwatch: Vec<i32>,
    /// Where the pruning of reported failures resumes.
    reported_from: Option<(Number, String, String)>,
}

impl Follow {
    /// The next timer.
    pub fn next_at(&self) -> Option<Instant> {
        self.candidates
            .values()
            .filter_map(|c| c.next)
            .chain(self.prune_at)
            .min()
    }

    /// The timer fired: what is due is marked, so that a pass that
    /// returns early never leaves a deadline in the past (no busy loop).
    pub fn fire(&mut self) {
        let now = Instant::now();
        for c in self.candidates.values_mut() {
            if c.next.is_some_and(|t| t <= now) {
                c.next = None;
                c.due = true;
            }
        }
        if self.prune_at.is_some_and(|t| t <= now) {
            self.prune_at = None;
            self.prune_due = true;
        }
    }

    /// What an event left to do.
    pub fn pending(&self) -> (usize, usize) {
        (self.candidates.values().filter(|c| c.due).count(), self.check.len())
    }

    pub fn retains(&self, uid: u32) -> bool {
        self.launches.values().any(|l| l.uid == uid)
    }

    pub fn empty(&self) -> bool {
        self.launches.is_empty() && self.candidates.is_empty() && self.reports.is_empty()
    }
}

/// A process of a chain: the scope's, then its ancestors.
#[derive(Clone, Debug)]
struct Link {
    pid: u32,
    start: u64,
    cgroup: Option<String>,
}

/// What following a proven scope did.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Following {
    /// Followed, or nothing left to do.
    Done,
    /// A start pin around it is not judged yet.
    Later,
    /// Reported as not followed, tried again.
    Failed,
}

/// A judgement (D5).
#[derive(Debug)]
enum Judged {
    Gone,
    /// Another incarnation at its path.
    Replaced,
    Empty,
    /// Something could not be read, or the walk was too long.
    Unresolved(String),
    Proven {
        launch: (Number, u64),
        pid: u32,
        start: u64,
    },
    /// No launch's: the tested processes' start times.
    Unproven {
        starts: Vec<u64>,
    },
}

/// The process `pid`, in the scope at `path` and of `uid`, then its
/// ancestors, oldest last; it stops at PID 1, at an ancestor older than
/// `floor`, at a link that changed or ended. `Ok(None)` when `pid` is not
/// such a process; the flag says the walk reached [`STEPS`].
fn chain<K: Kernel>(k: &mut K, pid: u32, path: &str, uid: u32, floor: u64) -> io::Result<Option<(Vec<Link>, bool)>> {
    let Some(first) = k.process(pid)? else {
        return Ok(None);
    };
    if first.cgroup.as_deref() != Some(path) || first.uid != uid {
        return Ok(None);
    }
    let mut links = vec![Link {
        pid,
        start: first.start,
        cgroup: first.cgroup.clone(),
    }];
    let mut cur = (pid, first);
    for _ in 0..STEPS {
        let ppid = cur.1.ppid;
        if ppid <= 1 {
            return Ok(Some((links, false)));
        }
        let Some(parent) = k.process(ppid)? else {
            return Ok(Some((links, false)));
        };
        // The child read again after its parent: the same process, with
        // the same parent (C6).
        match k.process(cur.0)? {
            Some(again) if again.start == cur.1.start && again.ppid == ppid => {}
            // The scope's own process changed: not that process.
            _ if links.len() == 1 => return Ok(None),
            _ => return Ok(Some((links, false))),
        }
        // A parent younger than its child: its PID was given again.
        if parent.start > cur.1.start {
            return Ok(Some((links, false)));
        }
        links.push(Link {
            pid: ppid,
            start: parent.start,
            cgroup: parent.cgroup.clone(),
        });
        if parent.start < floor {
            return Ok(Some((links, false)));
        }
        cur = (ppid, parent);
    }
    Ok(Some((links, true)))
}

/// The launch, if any, whose chain `links` proves (D5): the launched
/// process itself, or an ancestor in its launch scope, that scope still
/// its incarnation.
fn proves<K: Kernel>(
    k: &mut K,
    links: &[Link],
    launches: &[((Number, u64), Launch, Option<PathBuf>)],
) -> Option<(Number, u64)> {
    let first = links.first()?;
    for (key, l, pin) in launches {
        if first.pid == l.pid && first.start == l.start {
            return Some(*key);
        }
        if first.start < l.start {
            continue;
        }
        for a in &links[1..] {
            if a.start < l.start {
                break;
            }
            if a.cgroup.as_deref() == Some(l.scope.as_str()) {
                if pin.as_ref().is_some_and(|p| scope(k, &l.scope, p) == Scope::Holds) {
                    return Some(*key);
                }
                break;
            }
        }
    }
    None
}

fn judge<K: Kernel>(
    k: &mut K,
    path: &str,
    c: &Candidate,
    launches: &[((Number, u64), Launch, Option<PathBuf>)],
) -> Judged {
    let (app, uid) = (&c.app, c.uid);
    let opened = match k.open(path) {
        Ok(o) if o.inode == c.inode => o,
        Ok(_) => return Judged::Replaced,
        Err(OpenError::Io(e)) => return Judged::Unresolved(e.to_string()),
        Err(_) => return Judged::Gone,
    };
    let procs = match k.procs(&opened, SCOPE_PROCS) {
        Ok(p) => p,
        Err(e) => return Judged::Unresolved(e.to_string()),
    };
    if procs.is_empty() {
        return Judged::Empty;
    }
    let tested = match app.pid {
        Some(p) => vec![p],
        None => procs,
    };
    let floor = launches.iter().map(|l| l.1.start).min().unwrap_or(0);
    let mut starts = Vec::new();
    let mut unresolved = None;
    for pid in tested {
        match chain(k, pid, path, uid, floor) {
            Ok(Some((links, deep))) => {
                if let Some(launch) = proves(k, &links, launches) {
                    return Judged::Proven {
                        launch,
                        pid,
                        start: links[0].start,
                    };
                }
                starts.push(links[0].start);
                if deep {
                    unresolved = Some(format!("the ancestors of process {pid} go deeper than {STEPS}"));
                }
            }
            Ok(None) => {}
            Err(e) => unresolved = Some(e.to_string()),
        }
    }
    match unresolved {
        Some(why) => Judged::Unresolved(why),
        None => Judged::Unproven { starts },
    }
}

impl<K: Kernel> Task<K> {
    /// Retains a launch for following (D6): a user's `polywan launch`.
    pub(super) async fn follow_admit(&mut self, key: (Number, u64)) {
        if self.follow.launches.contains_key(&key) || self.follow.unadmitted.contains(&key) {
            return;
        }
        let Some(a) = self.attachments.get(&key) else {
            return;
        };
        let Some(Origin::Launch {
            uid, pid, start_time, ..
        }) = a.origin.clone()
        else {
            return;
        };
        if uid == 0 || !matches!(a.key, GroupKey::Launcher(_)) {
            return;
        }
        let scope = a.cgroup.clone();
        let full = |f: &Follow| {
            f.launches.len() >= RETAIN || f.launches.values().filter(|l| l.uid == uid).count() >= RETAIN_PER_UID
        };
        if full(&self.follow) {
            self.prune_launches().await;
        }
        if full(&self.follow) {
            tracing::warn!(
                "the launch in {scope} cannot be followed: {RETAIN_PER_UID} launches of user {uid} (or {RETAIN} in all) are followed already"
            );
            self.follow.unadmitted.insert(key);
            return;
        }
        tracing::debug!("following: the launch in {scope} awaits following (process {pid})");
        self.follow.launches.insert(
            key,
            Launch {
                uid,
                pid,
                start: start_time,
                scope,
                since: Instant::now(),
                gone: None,
            },
        );
        self.schedule_prune();
    }

    fn schedule_prune(&mut self) {
        if self.follow.prune_at.is_none() {
            self.follow.prune_at = Some(Instant::now() + PRUNE);
        }
    }

    /// Whether the launch awaits following (D6): its window, or its scope.
    fn awaits(&self, key: &(Number, u64), l: &Launch) -> bool {
        Instant::now() < l.since + AWAIT || self.attachments.contains_key(key)
    }

    /// Whether a unit created below a watched slice concerns following.
    pub(super) fn follows(&self, uid: u32, app: &App) -> bool {
        app.followable() && self.follow.retains(uid)
    }

    /// The units the tree found: the followable ones of a uid with a
    /// retained launch become candidates (D5).
    pub(super) async fn found_candidates(&mut self, units: &[(u32, String, bool)]) {
        if self.follow.launches.is_empty() {
            return;
        }
        let followed: BTreeSet<&String> = self
            .attachments
            .values()
            .filter(|a| matches!(a.key, GroupKey::Launcher(_)))
            .map(|a| &a.cgroup)
            .collect();
        let mut new = Vec::new();
        for (uid, path, _) in units {
            if self.follow.candidates.contains_key(path)
                || self
                    .follow
                    .reports
                    .get(path)
                    .is_some_and(|r| matches!(r.report, Report::Unmatched { .. }))
                || followed.contains(path)
            {
                continue;
            }
            let Some(name) = launch::last_component(path) else {
                continue;
            };
            let Parsed::App(app) = names::parse(name) else {
                continue;
            };
            if self.follows(*uid, &app) {
                new.push((*uid, path.clone(), app));
            }
        }
        if new.is_empty() {
            return;
        }
        let mut admitted = Vec::new();
        for (uid, path, app) in new {
            if self.make_room(uid) {
                admitted.push((uid, path, app));
            } else {
                self.follow.rescan.insert(uid);
            }
        }
        // Opened (its incarnation) and watched before their population is
        // read (R2-4); one gone already is no candidate.
        let running = self.watch.running;
        let paths: Vec<String> = admitted.iter().map(|a| a.1.clone()).collect();
        let opened = self
            .k(move |k| {
                paths
                    .iter()
                    .map(|p| {
                        let o = k.open(p).ok()?;
                        let wd = if running { k.watch_events(&o).ok() } else { None };
                        Some((o.inode, wd))
                    })
                    .collect::<Vec<_>>()
            })
            .await;
        let now = Instant::now();
        for ((uid, path, app), o) in admitted.into_iter().zip(opened) {
            let Some((inode, wd)) = o else {
                continue;
            };
            if let Some(wd) = wd {
                self.follow.files.insert(wd, path.clone());
            }
            tracing::debug!("following: {path} is a candidate (watched: {})", wd.is_some());
            self.follow.candidates.insert(
                path,
                Candidate {
                    uid,
                    app,
                    inode,
                    first: now,
                    step: 0,
                    next: None,
                    due: true,
                    wd,
                    backoff: Duration::ZERO,
                },
            );
        }
        self.schedule_prune();
    }

    /// A place for a candidate of `uid`: the oldest empty candidate yields
    /// its own when the bounds are reached (R2-3); `false` when none can.
    fn make_room(&mut self, uid: u32) -> bool {
        let f = &self.follow;
        let mine = f.candidates.values().filter(|c| c.uid == uid).count();
        if mine < CANDIDATES_PER_UID && f.candidates.len() < CANDIDATES {
            return true;
        }
        // Waiting (not due), oldest first: of this uid when it is at its
        // bound, otherwise of the uid with the most.
        let from = if mine >= CANDIDATES_PER_UID {
            uid
        } else {
            let mut per: BTreeMap<u32, usize> = BTreeMap::new();
            for c in f.candidates.values() {
                *per.entry(c.uid).or_default() += 1;
            }
            per.into_iter().max_by_key(|(_, n)| *n).map_or(uid, |(u, _)| u)
        };
        let oldest = f
            .candidates
            .iter()
            .filter(|(_, c)| c.uid == from && !c.due)
            .min_by_key(|(_, c)| c.first)
            .map(|(p, _)| p.clone());
        let Some(p) = oldest else {
            return false;
        };
        self.drop_candidate(&p);
        self.follow.rescan.insert(from);
        true
    }

    /// Forgets a candidate; its file watch is removed at the next pass
    /// (N8: no `IN_IGNORED` for a removed directory's files on 6.1 and
    /// 7.0).
    fn drop_candidate(&mut self, path: &str) {
        if let Some(c) = self.follow.candidates.remove(path)
            && let Some(wd) = c.wd
        {
            self.follow.files.remove(&wd);
            self.follow.unwatch.push(wd);
        }
    }

    /// A scope's directory was announced removed (a hint).
    pub(super) fn follow_removed(&mut self, path: &str) {
        if let Some(c) = self.follow.candidates.get_mut(path) {
            c.due = true;
        }
        if self.follow.reports.contains_key(path) {
            self.follow.check.insert(path.to_owned());
        }
    }

    /// A watched `cgroup.events` changed.
    pub(super) fn follow_modified(&mut self, wd: i32) {
        if let Some(p) = self.follow.files.get(&wd)
            && let Some(c) = self.follow.candidates.get_mut(p)
        {
            c.due = true;
        }
    }

    /// The end of a watch: `true` when it was a candidate's file watch.
    pub(super) fn follow_ignored(&mut self, wd: i32) -> bool {
        let Some(p) = self.follow.files.remove(&wd) else {
            return false;
        };
        if let Some(c) = self.follow.candidates.get_mut(&p) {
            c.wd = None;
            c.due = true;
        }
        true
    }

    /// The watcher is gone, with every file watch: candidates judged by
    /// their rechecks and the reconciliation.
    pub(super) fn follow_lost(&mut self) {
        self.follow.files.clear();
        for c in self.follow.candidates.values_mut() {
            c.wd = None;
            c.due = true;
        }
    }

    /// The following part of a pass: due candidates judged, data pruned.
    pub(super) async fn follow_pass(&mut self) {
        // Launches of a launcher group no longer usable (a reload) are
        // not followed.
        let usable: BTreeSet<Number> = self
            .setup
            .groups
            .iter()
            .filter(|g| g.launcher().is_some() && self.setup.usable(g))
            .map(|g| g.number)
            .collect();
        self.follow.launches.retain(|k, _| usable.contains(&k.0));
        if std::mem::take(&mut self.follow.prune_due) {
            self.prune_follow().await;
        }
        let checks = std::mem::take(&mut self.follow.check);
        if !checks.is_empty() {
            let gone: Vec<String> = self
                .k(move |k| {
                    checks
                        .into_iter()
                        .filter(|p| matches!(k.open(p), Err(OpenError::Gone | OpenError::BadPath)))
                        .collect()
                })
                .await;
            for p in gone {
                self.follow.reports.remove(&p);
            }
        }
        let due: Vec<String> = self
            .follow
            .candidates
            .iter()
            .filter(|(_, c)| c.due)
            .map(|(p, _)| p.clone())
            .collect();
        let mut reclaimed = false;
        for path in due {
            if let Some(c) = self.follow.candidates.get_mut(&path) {
                c.due = false;
            }
            self.judge_candidate(&path, &mut reclaimed).await;
        }
        // A uid that lost candidates to the bounds, with room again: its
        // scopes found by a walk, rate-limited (R2-3).
        let room: Vec<u32> = self
            .follow
            .rescan
            .iter()
            .copied()
            .filter(|u| self.follow.candidates.values().filter(|c| c.uid == *u).count() < CANDIDATES_PER_UID)
            .collect();
        if !room.is_empty() && self.follow.candidates.len() < CANDIDATES {
            for u in room {
                self.follow.rescan.remove(&u);
            }
            self.watch.overflowed();
        }
        let unwatch = std::mem::take(&mut self.follow.unwatch);
        self.unwatch_all(unwatch).await;
        if !self.follow.empty()
            || self
                .reported
                .iter()
                .any(|(n, ..)| self.group(*n).is_some_and(GroupSpec::dynamic))
        {
            self.schedule_prune();
        }
    }

    async fn judge_candidate(&mut self, path: &str, reclaimed: &mut bool) {
        let Some(c) = self.follow.candidates.get(path).cloned() else {
            return;
        };
        let launches: Vec<((Number, u64), Launch, Option<PathBuf>)> = self
            .follow
            .launches
            .iter()
            .filter(|(_, l)| l.uid == c.uid)
            .map(|(k, l)| (*k, l.clone(), self.attachments.get(k).map(|a| a.pin.clone())))
            .collect();
        if launches.is_empty() {
            return self.drop_candidate(path);
        }
        // The boundary (C6): a scope directly below a slice of the uid's
        // own manager, never PolyWAN's own control group.
        let own = self.own().await;
        match pid_target(Caller::User(c.uid), c.uid, path, own.as_deref(), &|_| true) {
            Ok(()) if path.ends_with(".scope") => {}
            Err((ErrorCode::AttachmentFailed, _)) => return self.reconcile_later(path),
            _ => return self.drop_candidate(path),
        }
        let (p, c2, ls) = (path.to_owned(), c.clone(), launches.clone());
        let judged = self.k(move |k| judge(k, &p, &c2, &ls)).await;
        tracing::debug!("following judged {path}: {judged:?}");
        match judged {
            Judged::Gone => self.drop_candidate(path),
            Judged::Replaced => {
                // The new incarnation found again, judged at once.
                self.drop_candidate(path);
                self.found_candidates(&[(c.uid, path.to_owned(), true)]).await;
                if let Some(c) = self.follow.candidates.get_mut(path) {
                    c.due = false;
                    c.next = Some(Instant::now());
                }
            }
            Judged::Empty => {
                let c = self.follow.candidates.get_mut(path).expect("a candidate");
                let next = match RECHECKS.get(c.step) {
                    Some(ms) => {
                        c.step += 1;
                        Some((c.first + Duration::from_millis(*ms)).max(Instant::now()))
                    }
                    // Its file's change judges it; without one, the
                    // reconciliation.
                    None if c.wd.is_some() => None,
                    None => Some(Instant::now() + RECONCILE),
                };
                c.next = next;
            }
            Judged::Unresolved(why) => {
                tracing::debug!("following {path} is unresolved ({why}): judged again");
                self.reconcile_later(path);
            }
            Judged::Proven { launch, pid, start } => match self.follow_scope(path, launch, pid, start, reclaimed).await
            {
                Following::Done => self.drop_candidate(path),
                Following::Later => self.reconcile_later(path),
                // Retried with FR-REC-5's backoff while the scope and the
                // launch's data last (FR-GRP-1).
                Following::Failed => {
                    if let Some(c) = self.follow.candidates.get_mut(path) {
                        c.backoff = if c.backoff.is_zero() {
                            BACKOFF_MIN
                        } else {
                            (c.backoff * 2).min(BACKOFF_MAX)
                        };
                        c.next = Some(Instant::now() + c.backoff);
                    }
                }
            },
            Judged::Unproven { starts } => {
                self.drop_candidate(path);
                // Reported only while a launch of its uid awaits following
                // and its process started after it (C5).
                let awaiting = launches
                    .iter()
                    .filter(|(k, l, _)| self.awaits(k, l))
                    .any(|(_, l, _)| starts.iter().any(|s| *s >= l.start));
                if awaiting {
                    tracing::info!(
                        "the scope {path} appeared while a launch awaits following, but no launch explains it"
                    );
                    self.add_report(path, c.uid, Report::Unmatched { pid: c.app.pid });
                }
            }
        }
    }

    /// Attaches a proven scope to its launch's group (D5), or reports why
    /// it cannot be (D7 (c)).
    pub(super) async fn follow_scope(
        &mut self,
        path: &str,
        launch: (Number, u64),
        pid: u32,
        start: u64,
        reclaimed: &mut bool,
    ) -> Following {
        let (Some(g), Some(l)) = (
            self.group(launch.0).cloned(),
            self.follow.launches.get(&launch).cloned(),
        ) else {
            return Following::Done;
        };
        if self
            .attachments
            .values()
            .any(|a| a.group == g.number && a.cgroup == path)
        {
            return Following::Done;
        }
        // A pin found at the start, not judged yet, may hold it or a
        // control group around it (C4, 15's Fable R1): judged again later.
        match self.waiting_around(path).await {
            Ok(false) => {}
            Ok(true) | Err(OpenError::Io(_)) => return Following::Later,
            Err(_) => return Following::Done,
        }
        // Reported once (its retries are not), the report kept while the
        // attempts fail.
        let not_followed = |t: &mut Self, reason: NotFollowedReason| {
            if !t.follow.reports.contains_key(path) {
                tracing::warn!(
                    "the scope {path} of the launch in {} is not followed yet ({reason}): it is tried again; attach it now with polywan attach {} --pid {pid}",
                    l.scope,
                    g.launcher().unwrap_or_default()
                );
            }
            t.add_report(
                path,
                l.uid,
                Report::NotFollowed {
                    launch,
                    launch_scope: l.scope.clone(),
                    pid,
                    reason,
                },
            );
        };
        if let Some((with, with_cgroup)) = self.nesting_other(g.number, path).await {
            not_followed(self, NotFollowedReason::Conflict { with, with_cgroup });
            return Following::Failed;
        }
        if let Some(detail) = self.dynamic_capacity(None, !std::mem::replace(reclaimed, true)).await {
            not_followed(self, NotFollowedReason::Capacity(detail));
            return Following::Failed;
        }
        let attached = self.attach_at(&g, path, true).await;
        // Reported once by `attach_at`; the status shows it as not
        // followed, retried by the candidate (FR-GRP-1: following is no
        // request).
        self.failures.remove(&(g.number, path.to_owned()));
        if let Err(detail) = attached {
            // A scope gone meanwhile is no failure.
            let p = path.to_owned();
            if matches!(
                self.k(move |k| k.open(&p).map(drop)).await,
                Err(OpenError::Gone | OpenError::BadPath)
            ) {
                return Following::Done;
            }
            not_followed(self, NotFollowedReason::Failed(detail));
            return Following::Failed;
        }
        let Some((key, _)) = self
            .attachments
            .iter()
            .find(|(_, a)| a.group == g.number && a.cgroup == path)
            .map(|(k, a)| (*k, a.clone()))
        else {
            return Following::Done;
        };
        // The target again: the same process, still in that scope, which
        // is still the one attached (C6).
        let (p, id) = (path.to_owned(), key.1);
        let still = self
            .k(move |k| {
                let same_dir = k.open(&p).is_ok_and(|o| cgroup::designates(o.inode, id));
                let same = matches!(k.process(pid), Ok(Some(i)) if i.start == start && i.cgroup.as_deref() == Some(p.as_str()));
                same_dir && same
            })
            .await;
        if !still {
            // A fresh attachment goes with the proof; judged again if the
            // scope is found again.
            self.remove_launch(key).await;
            return Following::Done;
        }
        if let Some(a) = self.attachments.get_mut(&key) {
            a.origin = Some(Origin::Followed { launch: launch.1 });
        }
        self.follow.reports.remove(path);
        tracing::info!(
            "the scope {path} was followed into {} from the launch in {}",
            g.key,
            l.scope
        );
        Following::Done
    }

    /// Following is released (the tree no longer wanted): its file
    /// watches removed.
    pub(super) async fn follow_clear(&mut self) {
        let mut wds: Vec<i32> = std::mem::take(&mut self.follow.files).into_keys().collect();
        wds.append(&mut self.follow.unwatch);
        self.follow = Follow::default();
        self.unwatch_all(wds).await;
    }

    /// A candidate judged again by the reconciliation.
    fn reconcile_later(&mut self, path: &str) {
        if let Some(c) = self.follow.candidates.get_mut(path) {
            c.next = Some(Instant::now() + RECONCILE);
        }
    }

    fn add_report(&mut self, path: &str, uid: u32, report: Report) {
        let f = &mut self.follow;
        let oldest = |f: &Follow, uid: Option<u32>| {
            f.reports
                .iter()
                .filter(|(_, r)| uid.is_none_or(|u| r.uid == u))
                .min_by_key(|(_, r)| r.at)
                .map(|(p, _)| p.clone())
        };
        if f.reports.values().filter(|r| r.uid == uid).count() >= REPORTS_PER_UID
            && let Some(p) = oldest(f, Some(uid))
        {
            f.reports.remove(&p);
        }
        if f.reports.len() >= REPORTS
            && let Some(p) = oldest(f, None)
        {
            f.reports.remove(&p);
        }
        f.reports.insert(
            path.to_owned(),
            Reported {
                uid,
                report,
                at: Instant::now(),
            },
        );
        self.schedule_prune();
    }

    /// The retained launches no longer needed are forgotten (D6, R2-2).
    pub(super) async fn prune_launches(&mut self) {
        let now = Instant::now();
        let mut ask = Vec::new();
        let keys: Vec<(Number, u64)> = self.follow.launches.keys().copied().collect();
        for key in keys {
            let awaits = {
                let l = &self.follow.launches[&key];
                self.awaits(&key, l)
            };
            let l = self.follow.launches.get_mut(&key).expect("a launch");
            if awaits {
                l.gone = None;
                continue;
            }
            let gone = *l.gone.get_or_insert(now);
            if now < gone + GRACE {
                continue;
            }
            ask.push((key, l.pid, l.start));
        }
        if ask.is_empty() {
            return;
        }
        // Kept while the launched process lives: it may move again.
        let dead: Vec<(Number, u64)> = self
            .k(move |k| {
                ask.into_iter()
                    .filter(|(_, pid, start)| !matches!(k.process(*pid), Ok(Some(i)) if i.start == *start))
                    .map(|(key, ..)| key)
                    .collect()
            })
            .await;
        for key in dead {
            self.follow.launches.remove(&key);
        }
    }

    /// The periodic pruning (R2-2): launches, candidates of uids without
    /// one, reports ended or expired, reported failures of ended scopes.
    async fn prune_follow(&mut self) {
        self.prune_launches().await;
        let attachments = &self.attachments;
        self.follow.unadmitted.retain(|k| attachments.contains_key(k));
        let orphans: Vec<String> = self
            .follow
            .candidates
            .iter()
            .filter(|(_, c)| !self.follow.retains(c.uid))
            .map(|(p, _)| p.clone())
            .collect();
        for p in orphans {
            self.drop_candidate(&p);
        }
        let now = Instant::now();
        self.follow
            .reports
            .retain(|_, r| !matches!(r.report, Report::Unmatched { .. }) || now < r.at + UNMATCHED_FOR);
        self.follow.check.extend(self.follow.reports.keys().cloned());
        self.prune_reported().await;
    }

    /// The `reported` keys of dynamic groups' scopes that are gone (each
    /// launch and application scope has its own, so they would only grow),
    /// at most [`PRUNE_REPORTED`] at a time, resumed where the last
    /// stopped (R2-2).
    async fn prune_reported(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        let from = match self.follow.reported_from.take() {
            Some(k) => Excluded(k),
            None => Unbounded,
        };
        let batch: Vec<(Number, String, String)> = self
            .reported
            .range((from, Unbounded))
            .filter(|(n, cg, _)| {
                self.group(*n).is_some_and(GroupSpec::dynamic)
                    && !self.attachments.values().any(|a| a.group == *n && &a.cgroup == cg)
            })
            .take(PRUNE_REPORTED)
            .cloned()
            .collect();
        if batch.len() == PRUNE_REPORTED {
            self.follow.reported_from = batch.last().cloned();
        }
        let paths: BTreeSet<String> = batch.iter().map(|b| b.1.clone()).collect();
        if paths.is_empty() {
            return;
        }
        let gone: BTreeSet<String> = self
            .k(move |k| {
                paths
                    .into_iter()
                    .filter(|p| matches!(k.open(p), Err(OpenError::Gone | OpenError::BadPath)))
                    .collect()
            })
            .await;
        self.reported.retain(|(_, cg, _)| !gone.contains(cg));
    }

    /// Following's reports, for the status.
    pub(super) fn follow_reports(&self) -> (Vec<NotFollowed>, Vec<UnmatchedScope>) {
        let mut not = Vec::new();
        let mut unmatched = Vec::new();
        for (path, r) in &self.follow.reports {
            match &r.report {
                Report::NotFollowed {
                    launch,
                    launch_scope,
                    pid,
                    reason,
                } => {
                    if let Some(g) = self.group(launch.0) {
                        not.push(NotFollowed {
                            group: g.key.clone(),
                            uid: r.uid,
                            launch: launch_scope.clone(),
                            scope: path.clone(),
                            pid: *pid,
                            reason: reason.clone(),
                        });
                    }
                }
                Report::Unmatched { pid } => unmatched.push(UnmatchedScope {
                    uid: r.uid,
                    scope: path.clone(),
                    pid: *pid,
                }),
            }
        }
        (not, unmatched)
    }
}
