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
//!   the launch's data last (FR-GRP-1: following is no request); an
//!   unproven one is an `unmatched_scope` for [`UNMATCHED_FOR`] when it is
//!   judged in the first [`REPORTED_WITHIN`] after a launch of its uid
//!   acknowledged in this run and holds a process started after that
//!   launch (owner's decision 46), never attributed; a launch adopted at a
//!   start reports none. Bounds: [`REPORTS_PER_UID`] per uid and
//!   [`REPORTS`] in all, the oldest dropped. A proven scope that a `unit`
//!   group's attachment covers is neither attached nor reported (FR-GRP-1's
//!   precedence: the unit's policy applies there, and the launch it came
//!   from has no attachment left to follow).

use super::super::apps::App;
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
/// Unmatched scopes are reported only when judged this long after a
/// launch's acknowledgement at most (FR-GRP-5, owner's decision 46: a
/// launched browser left open would make every later desktop application
/// one). Shorter than [`UNMATCHED_FOR`], so that an expired report never
/// reappears for the same launch.
pub const REPORTED_WITHIN: Duration = Duration::from_secs(60);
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
/// A Snap or Flatpak scope's processes tested per judgement, at most.
const SCOPE_PROCS: usize = 64;
/// A unit found: its uid, path and application.
type Found = (u32, String, App);

/// Units found opened at once when they become candidates.
const CHUNK: usize = 64;
/// A judgement goes on at most this far in a scope's list, then from its
/// start again.
const OFFSET_MAX: usize = 4096;
/// Reported failures of dynamic groups checked per pruning (R2-2).
const PRUNE_REPORTED: usize = 256;

/// A retained launch (D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// Its group: a number given again to another group is not it (F14).
    pub group: GroupKey,
    pub uid: u32,
    pub pid: u32,
    pub start: u64,
    /// Its launch scope.
    pub scope: String,
    /// Acknowledged, or adopted at a start.
    pub since: Instant,
    /// Until when an unproven scope is reported for it (owner's decision
    /// 46): [`REPORTED_WITHIN`] after its acknowledgement; none for a
    /// launch adopted at a start or admitted late by the bounds, past its
    /// first minute or unknown.
    pub report_until: Option<Instant>,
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
    /// The retry's backoff after a proven chain failed to be followed or
    /// an unresolved judgement (L3).
    pub backoff: Duration,
    /// Judged empty last: it may yield its place to a newcomer (R2-3).
    pub empty: bool,
    /// Where its next judgement goes on in its list of processes.
    pub offset: usize,
    /// Something in this round of windows could not be concluded.
    pub doubt: bool,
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
    /// The scope's incarnation: one created again at the path is not it
    /// (C5).
    inode: u64,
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
    /// The origin of the reconciliation's grid: candidates judged again
    /// share its instants, one wake-up for all (Fable's view 3).
    origin: Option<Instant>,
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

    /// Ages every report past [`UNMATCHED_FOR`] and makes the pruning
    /// due.
    #[cfg(test)]
    pub fn expire_reports(&mut self) {
        for r in self.reports.values_mut() {
            r.at = r.at.checked_sub(UNMATCHED_FOR).expect("an instant");
        }
        self.prune_due = true;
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

    /// The first instant of the reconciliation's grid at or after `at`.
    fn grid(&mut self, at: Instant) -> Instant {
        let origin = *self.origin.get_or_insert(at);
        let step = RECONCILE.as_millis().max(1);
        let n = at.saturating_duration_since(origin).as_millis().div_ceil(step);
        origin + Duration::from_millis(u64::try_from(n * step).unwrap_or(u64::MAX))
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
    /// Empty, or its named process not in it yet.
    Empty,
    /// Something could not be read, the walk was too long, or not every
    /// process could be tested (where the next judgement goes on in the
    /// scope's list).
    /// The flag: something tested in this round of windows could not be
    /// concluded.
    Unresolved(String, Option<usize>, bool),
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

/// A process tested by a judgement.
enum Chain {
    /// No such process now, or not of that uid.
    Absent,
    /// It exists, not in that scope.
    Elsewhere,
    /// It, then its ancestors, oldest last, and whether the walk was cut.
    Links(Vec<Link>, Cut),
}

/// Whether a chain's walk was cut.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    Whole,
    /// By [`STEPS`]: deeper than following looks.
    Deep,
    /// By the judgement's budget: tested again, whole, at the next one.
    Budget,
}

/// The `/proc` reads one judgement may make (L3).
const BUDGET: usize = 1024;

/// The process `pid`, in the scope at `path` and of `uid`, then its
/// ancestors; it stops at PID 1, at an ancestor older than `floor`, at a
/// link that changed or ended. Each read is taken from `budget`.
fn chain<K: Kernel>(k: &mut K, pid: u32, path: &str, uid: u32, floor: u64, budget: &mut usize) -> io::Result<Chain> {
    *budget = budget.saturating_sub(1);
    let Some(first) = k.process(pid)? else {
        return Ok(Chain::Absent);
    };
    if first.uid != uid {
        return Ok(Chain::Absent);
    }
    if first.cgroup.as_deref() != Some(path) {
        return Ok(Chain::Elsewhere);
    }
    let mut links = vec![Link {
        pid,
        start: first.start,
        cgroup: first.cgroup.clone(),
    }];
    let (mut cur, mut ppid) = ((pid, first.start), first.ppid);
    for _ in 0..STEPS {
        if ppid <= 1 {
            return Ok(Chain::Links(links, Cut::Whole));
        }
        if *budget < 2 {
            return Ok(Chain::Links(links, Cut::Budget));
        }
        *budget = budget.saturating_sub(1);
        let Some(parent) = k.process(ppid)? else {
            return Ok(Chain::Links(links, Cut::Whole));
        };
        // The child read again after its parent, its identity only (item
        // 17): the same process, with the same parent (C6).
        *budget = budget.saturating_sub(1);
        match k.stat(cur.0)? {
            Some((again_ppid, again_start)) if again_start == cur.1 && again_ppid == ppid => {}
            // Another process with that PID: the scope's own one changed.
            Some((_, again_start)) if again_start != cur.1 && links.len() == 1 => return Ok(Chain::Absent),
            None if links.len() == 1 => return Ok(Chain::Absent),
            // Its parent changed or it ended: the ancestry is lost, the
            // links read stand (F9).
            _ => return Ok(Chain::Links(links, Cut::Whole)),
        }
        // A parent younger than its child: its PID was given again.
        if parent.start > cur.1 {
            return Ok(Chain::Links(links, Cut::Whole));
        }
        links.push(Link {
            pid: ppid,
            start: parent.start,
            cgroup: parent.cgroup.clone(),
        });
        if parent.start < floor {
            return Ok(Chain::Links(links, Cut::Whole));
        }
        cur = (ppid, parent.start);
        ppid = parent.ppid;
    }
    Ok(Chain::Links(links, Cut::Deep))
}

/// The launch, if any, whose chain `links` proves (D5): the launched
/// process itself first, for every launch; then the ancestors, nearest
/// first, each in the launch scope that holds it, that scope still its
/// launch's incarnation (F1: nested launches follow the nearest).
fn proves<K: Kernel>(k: &mut K, links: &[Link], launches: &[((Number, u64), Launch, Option<PathBuf>)]) -> Proof {
    let Some(first) = links.first() else {
        return Proof::None;
    };
    // Launches nested by `exec` (`polywan launch a -- polywan launch b --
    // PROGRAM`) share the process: the nearest is the one whose launch
    // scope was made last, which has the greater control group ID (kernfs
    // gives new directories increasing IDs, measured; the order survives a
    // restart, unlike the acknowledgement's time, Codex R2-1, R3-2).
    if let Some((key, ..)) = launches
        .iter()
        .filter(|(_, l, _)| first.pid == l.pid && first.start == l.start)
        .max_by_key(|(key, ..)| key.1)
    {
        return Proof::Launch(*key);
    }
    for a in &links[1..] {
        for (key, l, pin) in launches {
            if first.start < l.start || a.start < l.start || a.cgroup.as_deref() != Some(l.scope.as_str()) {
                continue;
            }
            match pin.as_ref().map(|p| scope(k, &l.scope, p)) {
                Some(Scope::Holds) => return Proof::Launch(*key),
                // The nearest launch scope unreadable now: judged again,
                // never an outer launch instead (Fable N2).
                Some(Scope::Unknown) => return Proof::Unknown,
                _ => {}
            }
        }
    }
    Proof::None
}

/// What a chain proves.
enum Proof {
    Launch((Number, u64)),
    /// A launch scope on the chain could not be read.
    Unknown,
    None,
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
        Err(OpenError::Io(e)) => return Judged::Unresolved(e.to_string(), None, false),
        Err(_) => return Judged::Gone,
    };
    // The list read up to one more than this judgement's window: a scope
    // with more processes is judged window by window, each retry going on
    // where the last stopped (Codex R2-4).
    let procs = match k.procs(&opened, c.offset + SCOPE_PROCS + 1) {
        Ok(p) => p,
        Err(e) => return Judged::Unresolved(e.to_string(), None, false),
    };
    if procs.is_empty() {
        return Judged::Empty;
    }
    let off = if c.offset < procs.len() { c.offset } else { 0 };
    let end = (off + SCOPE_PROCS).min(procs.len());
    // The window's end when the list goes on; `None` when it is the last.
    let mut next = (app.pid.is_none() && procs.len() > end).then_some(end);
    // Each tested process with its place in the list (`None`: tested
    // first, a retained launch's launched process).
    let tested: Vec<(u32, Option<usize>)> = match app.pid {
        Some(p) => vec![(p, None)],
        // By its processes: the retained launches' launched processes
        // first (`cgroup.procs` has no order, F10), then the window.
        None => {
            let mut first: Vec<u32> = launches.iter().map(|l| l.1.pid).collect();
            first.sort_unstable();
            first.dedup();
            let mut v: Vec<(u32, Option<usize>)> = first.iter().map(|p| (*p, None)).collect();
            v.extend(
                (off..end)
                    .filter(|i| !first.contains(&procs[*i]))
                    .map(|i| (procs[i], Some(i))),
            );
            v
        }
    };
    let floor = launches.iter().map(|l| l.1.start).min().unwrap_or(0);
    let mut budget = BUDGET;
    let mut starts = Vec::new();
    // Something tested that could not be concluded (a read error, a chain
    // cut short, a launch scope unreadable).
    let mut unresolved = None;
    let mut cut = None;
    for (pid, at) in tested {
        if budget == 0 {
            cut = Some(format!("{path}'s processes need more than {BUDGET} reads"));
            // Going on from this process at the next judgement.
            next = Some(at.unwrap_or(off));
            break;
        }
        match chain(k, pid, path, uid, floor, &mut budget) {
            Ok(Chain::Links(links, cut_by)) => {
                match proves(k, &links, launches) {
                    Proof::Launch(launch) => {
                        return Judged::Proven {
                            launch,
                            pid,
                            start: links[0].start,
                        };
                    }
                    Proof::Unknown => unresolved = Some(format!("a launch scope above process {pid} cannot be read")),
                    Proof::None => {}
                }
                match cut_by {
                    Cut::Whole => starts.push(links[0].start),
                    Cut::Deep => {
                        starts.push(links[0].start);
                        unresolved = Some(format!("the ancestors of process {pid} go deeper than PolyWAN looks"));
                    }
                    // Its chain tested again, whole, with the next
                    // judgement's budget (one chain needs at most 2 ×
                    // STEPS + 1 reads, within it; Codex R4-1).
                    Cut::Budget => {
                        cut = Some(format!("{path}'s processes need more than {BUDGET} reads"));
                        next = Some(at.unwrap_or(off));
                        break;
                    }
                }
            }
            // The scope's named process not in it yet (C7): awaited like an
            // empty scope's.
            Ok(Chain::Elsewhere) if app.pid.is_some() => return Judged::Empty,
            Ok(_) => {}
            Err(e) => unresolved = Some(e.to_string()),
        }
    }
    // Unproven only after a whole round of windows in which everything
    // tested was concluded; otherwise the next round starts again from the
    // list's start (Codex R3-1).
    let doubt = c.doubt || unresolved.is_some();
    match next {
        Some(n) => {
            let why = unresolved
                .or(cut)
                .unwrap_or_else(|| format!("{path} holds more than {SCOPE_PROCS} processes"));
            Judged::Unresolved(why, Some(n), doubt)
        }
        None if doubt => Judged::Unresolved(
            unresolved.unwrap_or_else(|| format!("some of {path}'s processes could not be judged")),
            None,
            false,
        ),
        None => Judged::Unproven { starts },
    }
}

impl<K: Kernel> Task<K> {
    /// Retains a launch for following (D6): a user's `polywan launch`,
    /// just acknowledged.
    pub(super) async fn follow_admit(&mut self, key: (Number, u64)) {
        self.admit(key, false, true).await;
    }

    /// Retains a recorded launch adopted at a start (D6): it reports no
    /// unmatched scope (owner's decision 46).
    pub(super) async fn follow_adopt(&mut self, key: (Number, u64)) {
        self.admit(key, false, false).await;
    }

    /// [`Self::follow_admit`]; `again`: a launch refused before, tried at a
    /// pruning (its refusal logged once, Fable N1); `fresh`: just
    /// acknowledged.
    async fn admit(&mut self, key: (Number, u64), again: bool, fresh: bool) -> bool {
        if self.follow.launches.contains_key(&key) || self.follow.unadmitted.contains(&key) {
            return false;
        }
        let Some(a) = self.attachments.get(&key) else {
            return false;
        };
        let Some(Origin::Launch {
            uid, pid, start_time, ..
        }) = a.origin.clone()
        else {
            return false;
        };
        if uid == 0 || !matches!(a.key, GroupKey::Launcher(_)) {
            return false;
        }
        let (scope, group) = (a.cgroup.clone(), a.key.clone());
        let full = |f: &Follow| {
            f.launches.len() >= RETAIN || f.launches.values().filter(|l| l.uid == uid).count() >= RETAIN_PER_UID
        };
        if full(&self.follow) {
            self.prune_launches(true).await;
        }
        if full(&self.follow) {
            if !again {
                tracing::warn!(
                    "the launch in {scope} cannot be followed: {RETAIN_PER_UID} launches of user {uid} (or {RETAIN} in all) are followed already"
                );
            }
            self.follow.unadmitted.insert(key);
            self.schedule_prune();
            return false;
        }
        tracing::debug!("following: the launch in {scope} awaits following (process {pid})");
        self.follow.launches.insert(
            key,
            Launch {
                group,
                uid,
                pid,
                start: start_time,
                scope,
                since: Instant::now(),
                report_until: fresh.then(|| Instant::now() + crate::test_hooks::unmatched_within(REPORTED_WITHIN)),
                gone: None,
            },
        );
        self.schedule_prune();
        true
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
            if self.follow.candidates.contains_key(path) || followed.contains(path) {
                continue;
            }
            let Some(app) = launch::last_component(path).and_then(super::apps::parse_unit) else {
                continue;
            };
            if self.follows(*uid, &app) {
                new.push((*uid, path.clone(), app));
            }
        }
        if new.is_empty() {
            return;
        }
        // Opened first (their incarnations): one gone already is no
        // candidate, nor one reported unmatched in this incarnation, which
        // never takes a place (C5, Fable N3). In chunks, so that the
        // descriptors held at once stay few (Codex R3-3); one that cannot be
        // opened for another reason is found again by a walk.
        let unmatched: BTreeMap<String, u64> = self
            .follow
            .reports
            .iter()
            .filter(|(_, r)| matches!(r.report, Report::Unmatched { .. }))
            .map(|(p, r)| (p.clone(), r.inode))
            .collect();
        let running = self.watch.running;
        let mut opened: Vec<(Found, (u64, Option<i32>))> = Vec::new();
        let mut failed = false;
        let mut rest = new.into_iter().peekable();
        while rest.peek().is_some() {
            let chunk: Vec<(u32, String, App)> = rest.by_ref().take(CHUNK).collect();
            let paths: Vec<String> = chunk.iter().map(|n| n.1.clone()).collect();
            let unmatched = unmatched.clone();
            let found = self
                .k(move |k| {
                    paths
                        .iter()
                        .map(|p| match k.open(p) {
                            Ok(o) if unmatched.get(p) == Some(&o.inode) => Ok(None),
                            Ok(o) => Ok(Some(o)),
                            Err(OpenError::Io(_)) => Err(()),
                            Err(_) => Ok(None),
                        })
                        .collect::<Vec<_>>()
                })
                .await;
            // Places taken one at a time, those of this batch counted (C1).
            let mut admitted: Vec<(u32, String, App, Opened)> = Vec::new();
            for ((uid, path, app), o) in chunk.into_iter().zip(found) {
                let o = match o {
                    Ok(Some(o)) => o,
                    Ok(None) => continue,
                    Err(()) => {
                        failed = true;
                        continue;
                    }
                };
                let mine =
                    admitted.iter().filter(|a| a.0 == uid).count() + opened.iter().filter(|(a, _)| a.0 == uid).count();
                if self.make_room(uid, mine, admitted.len() + opened.len()) {
                    admitted.push((uid, path, app, o));
                } else {
                    self.follow.rescan.insert(uid);
                }
            }
            // Watched before their population is read (R2-4); the
            // descriptors closed then.
            let watched = self
                .k(move |k| {
                    admitted
                        .into_iter()
                        .map(|(uid, path, app, o)| {
                            let wd = if running { k.watch_events(&o).ok() } else { None };
                            ((uid, path, app), (o.inode, wd))
                        })
                        .collect::<Vec<_>>()
                })
                .await;
            opened.extend(watched);
        }
        if failed {
            self.watch.overflowed();
        }
        let now = Instant::now();
        for ((uid, path, app), (inode, wd)) in opened {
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
                    // Judged at once, also when found outside a pass.
                    next: Some(now),
                    due: true,
                    wd,
                    backoff: Duration::ZERO,
                    empty: false,
                    offset: 0,
                    doubt: false,
                },
            );
        }
        self.schedule_prune();
    }

    /// A place for a candidate of `uid`, `mine` of its own and `batch` in
    /// all already promised: the oldest empty candidate yields its own
    /// when the bounds are reached (R2-3); `false` when none can.
    fn make_room(&mut self, uid: u32, mine: usize, batch: usize) -> bool {
        let f = &self.follow;
        let mine = mine + f.candidates.values().filter(|c| c.uid == uid).count();
        let total = batch + f.candidates.len();
        if mine < CANDIDATES_PER_UID && total < CANDIDATES {
            return true;
        }
        // Judged empty and waiting, oldest first: of this uid when it is at
        // its bound, otherwise of the uid with the most (C1).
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
            .filter(|(_, c)| c.uid == from && c.empty && !c.due)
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

    /// The watcher's queue overflowed: a change of a candidate's file or
    /// its removal may be lost, every candidate is judged again (C3, F6).
    pub(super) fn follow_overflowed(&mut self) {
        for c in self.follow.candidates.values_mut() {
            c.due = true;
        }
        if !self.follow.reports.is_empty() {
            self.follow.check.extend(self.follow.reports.keys().cloned());
        }
    }

    /// The watcher is gone, with every file watch: candidates judged by
    /// their rechecks and the reconciliation, watched again once it is
    /// back.
    pub(super) fn follow_lost(&mut self) {
        self.follow.files.clear();
        self.follow.unwatch.clear();
        for c in self.follow.candidates.values_mut() {
            c.wd = None;
            c.due = true;
        }
    }

    /// The following part of a pass: due candidates judged, data pruned.
    pub(super) async fn follow_pass(&mut self) {
        // Launches of a launcher group no longer usable (a reload), or
        // whose number another group took, are not followed.
        let usable: BTreeMap<Number, GroupKey> = self
            .setup
            .groups
            .iter()
            .filter(|g| g.launcher().is_some() && self.setup.usable(g))
            .map(|g| (g.number, g.key.clone()))
            .collect();
        self.follow
            .launches
            .retain(|k, l| usable.get(&k.0).is_some_and(|g| *g == l.group));
        if std::mem::take(&mut self.follow.prune_due) {
            self.prune_follow().await;
        }
        // A scope not followed that its launch's group now holds (attached
        // by hand, the report's remedy): its report ends, whatever its proof
        // (Codex R2-5).
        if self
            .follow
            .reports
            .values()
            .any(|r| matches!(r.report, Report::NotFollowed { .. }))
        {
            let mut held: BTreeMap<&str, Vec<(Number, u64)>> = BTreeMap::new();
            for a in self.attachments.values() {
                held.entry(a.cgroup.as_str()).or_default().push((a.group, a.cgroup_id));
            }
            self.follow.reports.retain(|path, r| match &r.report {
                Report::NotFollowed { launch, .. } => !held.get(path.as_str()).is_some_and(|v| {
                    v.iter()
                        .any(|(n, id)| *n == launch.0 && cgroup::designates(r.inode, *id))
                }),
                Report::Unmatched { .. } => true,
            });
        }
        let checks: Vec<(String, u64)> = std::mem::take(&mut self.follow.check)
            .into_iter()
            .filter_map(|p| {
                let inode = self.follow.reports.get(&p)?.inode;
                Some((p, inode))
            })
            .collect();
        if !checks.is_empty() {
            // Ended, or another incarnation at its path (C5).
            let ended: Vec<String> = self
                .k(move |k| {
                    checks
                        .into_iter()
                        .filter(|(p, inode)| replaced(k, p, *inode))
                        .map(|(p, _)| p)
                        .collect()
                })
                .await;
            for p in ended {
                self.follow.reports.remove(&p);
            }
        }
        // Candidates not watched while the watcher runs (it was created
        // again, or a watch failed): watched again (F6).
        if self.watch.running {
            let unwatched: Vec<(String, u64)> = self
                .follow
                .candidates
                .iter()
                .filter(|(_, c)| c.wd.is_none())
                .map(|(p, c)| (p.clone(), c.inode))
                .collect();
            if !unwatched.is_empty() {
                let wds: Vec<(String, Option<i32>)> = self
                    .k(move |k| {
                        unwatched
                            .into_iter()
                            .map(|(p, inode)| {
                                let wd = k
                                    .open(&p)
                                    .ok()
                                    .filter(|o| o.inode == inode)
                                    .and_then(|o| k.watch_events(&o).ok());
                                (p, wd)
                            })
                            .collect()
                    })
                    .await;
                for (p, wd) in wds {
                    let Some(wd) = wd else { continue };
                    self.follow.files.insert(wd, p.clone());
                    if let Some(c) = self.follow.candidates.get_mut(&p) {
                        c.wd = Some(wd);
                        c.due = true;
                    }
                }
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
            Err((ErrorCode::AttachmentFailed, _)) => return self.reconcile_later(path, false),
            _ => return self.drop_candidate(path),
        }
        // The candidate and the launches go to the blocking side and come
        // back, not cloned.
        let p = path.to_owned();
        let (judged, c, launches) = self
            .k(move |k| {
                let j = judge(k, &p, &c, &launches);
                (j, c, launches)
            })
            .await;
        tracing::debug!("following judged {path}: {judged:?}");
        if let Some(cand) = self.follow.candidates.get_mut(path) {
            cand.empty = matches!(judged, Judged::Empty);
        }
        match judged {
            Judged::Gone => self.drop_candidate(path),
            Judged::Replaced => {
                // The new incarnation found again, judged at once.
                self.drop_candidate(path);
                self.found_candidates(&[(c.uid, path.to_owned(), true)]).await;
            }
            Judged::Empty => {
                let now = Instant::now();
                let cand = self.follow.candidates.get_mut(path).expect("a candidate");
                let next = match RECHECKS.get(cand.step) {
                    Some(ms) => {
                        cand.step += 1;
                        Some((cand.first + Duration::from_millis(*ms)).max(now))
                    }
                    // Its file's change judges it; without one, the
                    // reconciliation.
                    None if cand.wd.is_some() => None,
                    None => Some(self.follow.grid(now + RECONCILE)),
                };
                if let Some(cand) = self.follow.candidates.get_mut(path) {
                    cand.next = next;
                }
            }
            Judged::Unresolved(why, next, doubt) => {
                tracing::debug!("following {path} is unresolved ({why}): judged again");
                if let Some(c) = self.follow.candidates.get_mut(path) {
                    // Wrapped round at a bound: the list read stays bounded,
                    // and a new round begins.
                    c.offset = next.filter(|n| *n < OFFSET_MAX).unwrap_or(0);
                    c.doubt = doubt && c.offset != 0;
                }
                self.reconcile_later(path, true);
            }
            Judged::Proven { launch, pid, start } => match self.follow_scope(path, launch, pid, start, reclaimed).await
            {
                Following::Done => self.drop_candidate(path),
                Following::Later => self.reconcile_later(path, false),
                // Retried with FR-REC-5's backoff while the scope and the
                // launch's data last (FR-GRP-1).
                Following::Failed => {
                    if let Some(c) = self.follow.candidates.get_mut(path) {
                        c.backoff = next_backoff(c.backoff);
                        c.next = Some(Instant::now() + c.backoff);
                    }
                }
            },
            Judged::Unproven { starts } => {
                self.drop_candidate(path);
                // Reported only in the first minute after a launch of its
                // uid, holding a process started after it (C5, owner's
                // decision 46). The starts are the final window's: a Snap
                // or Flatpak scope crowded beyond it can miss its report,
                // which is information only.
                let now = Instant::now();
                let awaiting = launches
                    .iter()
                    .filter(|(_, l, _)| l.report_until.is_some_and(|u| now < u))
                    .any(|(_, l, _)| starts.iter().any(|s| *s >= l.start));
                if awaiting {
                    tracing::info!("the scope {path} appeared within a minute of a launch, but no launch explains it");
                    self.add_report(path, c.uid, c.inode, Report::Unmatched { pid: c.app.pid });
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
        // Attached already (by `polywan attach --pid`, the report's remedy):
        // its report ends when that attachment is this incarnation (C6).
        if let Some(id) = self
            .attachments
            .values()
            .find(|a| a.group == g.number && a.cgroup == path)
            .map(|a| a.cgroup_id)
        {
            let p = path.to_owned();
            if self
                .k(move |k| k.open(&p).is_ok_and(|o| cgroup::designates(o.inode, id)))
                .await
            {
                self.follow.reports.remove(path);
            }
            return Following::Done;
        }
        // A `unit` group's attachment covers the scope (FR-GRP-1's
        // precedence): its policy applies there, and there is no launch to
        // follow.
        self.own().await;
        if let Some((by, _)) = self.covering(path) {
            tracing::debug!("following: the scope {path} is covered by {by}, not followed");
            self.follow.reports.remove(path);
            return Following::Done;
        }
        // A pin of the launch's group found at the start, not judged yet,
        // may hold it or a control group around it (C4): judged again
        // later, never a second attachment of the group. Another group's
        // waiting pin is no obstacle.
        match self.waiting_around(g.number, path).await {
            Ok(false) => {}
            Ok(true) | Err(OpenError::Io(_)) => return Following::Later,
            Err(_) => return Following::Done,
        }
        // Reported once (its retries are not), the report kept while the
        // attempts fail.
        let inode = self.follow.candidates.get(path).map_or(0, |c| c.inode);
        let not_followed = |t: &mut Self, reason: NotFollowedReason| {
            if !t.follow.reports.contains_key(path) {
                let remedy = match reason {
                    NotFollowedReason::Conflict { .. } => "keep only one of the two policies and reload".to_owned(),
                    _ => format!(
                        "attach it now with polywan attach {} --pid {pid}",
                        g.launcher().unwrap_or_default()
                    ),
                };
                tracing::warn!(
                    "the scope {path} of the launch in {} is not followed yet ({reason}): it is tried again; {remedy}",
                    l.scope
                );
            }
            t.add_report(
                path,
                l.uid,
                inode,
                Report::NotFollowed {
                    launch,
                    launch_scope: l.scope.clone(),
                    pid,
                    reason,
                },
            );
        };
        match self.nesting_other(g.number, path).await {
            None => {}
            // Answered above already: the shared check asks it again.
            Some(apps::Nesting::Covered { .. }) => {
                self.follow.reports.remove(path);
                return Following::Done;
            }
            Some(apps::Nesting::Conflict { with, with_cgroup }) => {
                not_followed(self, NotFollowedReason::Conflict { with, with_cgroup });
                return Following::Failed;
            }
        }
        if let Some(detail) = self
            .dynamic_capacity(path, false, !std::mem::replace(reclaimed, true))
            .await
        {
            not_followed(self, NotFollowedReason::Capacity(detail));
            return Following::Failed;
        }
        // Reported as not followed, not as an attachment failure: the status
        // shows it once, retried by the candidate (FR-GRP-1: following is
        // no request; item 18).
        let key = match self.try_attach_at(&g, path, true).await {
            Ok(key) => key,
            Err((_, detail)) => {
                // A scope gone meanwhile is no failure.
                let p = path.to_owned();
                if self.k(move |k| gone(k, &p)).await {
                    return Following::Done;
                }
                not_followed(self, NotFollowedReason::Failed(detail));
                return Following::Failed;
            }
        };
        // The target again: the same process, of the launch's uid, still
        // in that scope, which is still the one attached (C6, C8).
        let (p, id, uid) = (path.to_owned(), key.1, l.uid);
        let still = self
            .k(move |k| {
                let same_dir = k.open(&p).is_ok_and(|o| cgroup::designates(o.inode, id));
                let same = matches!(k.process(pid), Ok(Some(i)) if i.start == start && i.uid == uid && i.cgroup.as_deref() == Some(p.as_str()));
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

    /// A candidate judged again by the reconciliation, on its shared grid;
    /// `grow`: an unresolved judgement, judged again with FR-REC-5's
    /// backoff (L3).
    fn reconcile_later(&mut self, path: &str, grow: bool) {
        let Some(c) = self.follow.candidates.get_mut(path) else {
            return;
        };
        let after = if grow {
            c.backoff = next_backoff(c.backoff).max(RECONCILE);
            c.backoff
        } else {
            RECONCILE
        };
        let at = self.follow.grid(Instant::now() + after);
        if let Some(c) = self.follow.candidates.get_mut(path) {
            c.next = Some(at);
        }
    }

    /// Records a report; one already there is updated in place, keeping
    /// its time, so that it neither evicts another nor counts as new
    /// (C12).
    fn add_report(&mut self, path: &str, uid: u32, inode: u64, report: Report) {
        let f = &mut self.follow;
        if let Some(r) = f.reports.get_mut(path) {
            if r.inode == inode {
                r.report = report;
                return;
            }
            f.reports.remove(path);
        }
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
                inode,
                report,
                at: Instant::now(),
            },
        );
        self.schedule_prune();
    }

    /// The retained launches no longer needed are forgotten (D6, R2-2);
    /// `full`: the bounds are reached, so a launch whose scope is gone and
    /// whose launched process ended goes at once, within its window too
    /// (it proves nothing any more, F8).
    pub(super) async fn prune_launches(&mut self, full: bool) {
        let now = Instant::now();
        let mut ask = Vec::new();
        let keys: Vec<(Number, u64)> = self.follow.launches.keys().copied().collect();
        for key in keys {
            let (awaits, attached) = {
                let l = &self.follow.launches[&key];
                (self.awaits(&key, l), self.attachments.contains_key(&key))
            };
            let l = self.follow.launches.get_mut(&key).expect("a launch");
            if full && !attached {
                ask.push((key, l.pid, l.start));
                continue;
            }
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
        // Kept while the launched process lives (it may move again), and
        // while it cannot be read (C9).
        let dead: Vec<(Number, u64)> = self
            .k(move |k| {
                ask.into_iter()
                    .filter(|(_, pid, start)| match k.stat(*pid) {
                        Ok(Some((_, s))) => s != *start,
                        Ok(None) => true,
                        Err(_) => false,
                    })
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
        self.prune_launches(false).await;
        let attachments = &self.attachments;
        self.follow.unadmitted.retain(|k| attachments.contains_key(k));
        // Launches refused by the bounds, admitted when places free up (F8);
        // their user's scopes are then judged again, unmatched ones included
        // (a move may have come before, Codex R2-3); an unmatched one is
        // reported again only within another launch's minute (a late launch
        // reports none, owner's decision 46), so its report can end early.
        let mut late = BTreeSet::new();
        for key in std::mem::take(&mut self.follow.unadmitted) {
            if self.admit(key, true, false).await
                && let Some(l) = self.follow.launches.get(&key)
            {
                late.insert(l.uid);
            }
        }
        if !late.is_empty() {
            self.follow
                .reports
                .retain(|_, r| !(late.contains(&r.uid) && matches!(r.report, Report::Unmatched { .. })));
            self.watch.overflowed();
        }
        // A user whose candidates yielded their places, still at its bound:
        // its scopes found again by a walk, so that the places rotate (Codex
        // R2-2).
        if !self.follow.rescan.is_empty() {
            self.watch.overflowed();
        }
        // A candidate's removal or file change may have given no event (a
        // slice not watched, a kernel before 7.1): every one judged (F6).
        for c in self.follow.candidates.values_mut() {
            c.due = true;
        }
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
        self.prune_app_markers();
        let attached: BTreeSet<(Number, &str)> = self
            .attachments
            .values()
            .map(|a| (a.group, a.cgroup.as_str()))
            .collect();
        let batch: Vec<(Number, String, String)> = self
            .reported
            .range((from, Unbounded))
            .filter(|(n, cg, _)| {
                cg.starts_with('/')
                    && self.group(*n).is_some_and(GroupSpec::dynamic)
                    && !attached.contains(&(*n, cg.as_str()))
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
            .k(move |k| paths.into_iter().filter(|p| gone(k, p)).collect())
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
