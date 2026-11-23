//! The groups task's watcher (design note 16 D1, D2, N1, N5, N8, R2-5):
//! one inotify instance, two uses.
//!
//! - **Dynamic attachments' parents** (design note 15 D6): the parent of
//!   each launch or application attachment is watched, so that the
//!   attachment's removal is found by its parent's `IN_DELETE`.
//! - **The tree** (FR-GRP-4): active while the configuration has a usable
//!   `application` or launcher group. Watched: the hierarchy's root (so
//!   that `/user.slice` is found when it is created again), `/user.slice`,
//!   each `user-UID.slice`, each `user@UID.service` at its canonical place
//!   and, below each manager, `app.slice`, `app-graphical.slice` and every
//!   `*.slice` below them. Each directory is opened, watched through its
//!   descriptor, then enumerated (N1: no child is missed); the scopes and
//!   services found below a watched slice are the units the applications
//!   and following judge.
//!
//! Every watch asks the same mask (`IN_CREATE|IN_DELETE|IN_ONLYDIR`):
//! inotify keeps one mask per inode, and one directory can hold both
//! roles, counted per descriptor; the last role released unwatches it
//! explicitly. A removed directory gives `IN_IGNORED` on 7.1 only (N8), so
//! a node is dropped on its parent's `IN_DELETE`, when its path is absent
//! or holds another directory (the identity rule, 15 F1), with its
//! subtree; losing bookkeeping never detaches an attachment.
//!
//! Bounds (C2, R2-3): at most [`TREE_BOUND`] tree watches, at most
//! [`PER_MANAGER`] per user manager (its structural nodes always); a
//! walk visits at most [`WALK_PER_UID`] directories per user and resumes
//! where it stopped (a truncated walk concludes nothing). A directory
//! that cannot be watched (a bound, `ENOSPC`, `EMFILE`) leaves its subtree
//! to a walk every [`FALLBACK`], shown as `scope_watch_limit` while it
//! lasts; without a watcher the whole tree is walked every [`FALLBACK`]
//! and the watcher is created again with FR-REC-5's backoff. An overflow
//! walks the tree again, at most once a second, backing off to once every
//! 30 s while overflows repeat.

use super::super::cgroup::uid_in;
use super::*;

/// At most this many tree watches (D2).
pub const TREE_BOUND: usize = 1024;
/// At most this many tree watches per user manager (C2).
pub const PER_MANAGER: usize = 64;
/// A walk visits at most this many directories of one user (C2).
pub const WALK_PER_UID: usize = 4096;
/// Created directories remembered between passes, at most.
const CREATED: usize = 4096;
/// Slices nested below `app.slice` or `app-graphical.slice`, at most: an
/// implementation bound (FR-GRP-4) far beyond systemd's own slices (one
/// level per `-` of a slice's name; desktops make one or two), which keeps
/// a path within about 4 KiB.
pub const NESTED: u8 = 16;
/// Directories refused (not watched) remembered per user; the walk of what
/// is not watched runs while any is.
pub const REFUSED_PER_UID: usize = 64;
/// The walk of what cannot be watched (D2).
pub const FALLBACK: Duration = Duration::from_secs(30);
const REWALK_MIN: Duration = Duration::from_secs(1);
const REWALK_MAX: Duration = Duration::from_secs(30);

/// A tree directory's place (D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// The hierarchy's root.
    Root,
    /// `/user.slice`.
    Users,
    /// `user-UID.slice`.
    User(u32),
    /// `user@UID.service`.
    Manager(u32),
    /// `app.slice`, `app-graphical.slice` (depth 0) and the slices below
    /// them, at most [`NESTED`] levels deep.
    Apps(u32, u8),
}

/// What a directory below a tree directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Child {
    Node(Place),
    /// A scope or service of this uid's manager, below a watched slice.
    Unit(u32),
    /// A slice nested deeper than [`NESTED`] below `app.slice` or
    /// `app-graphical.slice`: neither watched nor walked (systemd nests a
    /// slice one level per `-` of its name; deeper ones are made by hand).
    Deep(u32),
    Not,
}

impl Place {
    pub fn uid(self) -> Option<u32> {
        match self {
            Place::User(u) | Place::Manager(u) | Place::Apps(u, _) => Some(u),
            Place::Root | Place::Users => None,
        }
    }

    /// Counted in its manager's quota.
    fn managed(self) -> bool {
        matches!(self, Place::Manager(_) | Place::Apps(..))
    }

    pub fn child(self, name: &str) -> Child {
        match self {
            Place::Root if name == "user.slice" => Child::Node(Place::Users),
            Place::Users => uid_in(name, "user-", ".slice").map_or(Child::Not, |u| Child::Node(Place::User(u))),
            Place::User(u) if uid_in(name, "user@", ".service") == Some(u) => Child::Node(Place::Manager(u)),
            Place::Manager(u) if name == "app.slice" || name == "app-graphical.slice" => Child::Node(Place::Apps(u, 0)),
            // Below them only names systemd can give a unit: any other was
            // made by hand (`mkdir`), never by the user's manager.
            Place::Apps(..) if !unit_name(name) => Child::Not,
            Place::Apps(u, d) if name.ends_with(".slice") && d >= NESTED => Child::Deep(u),
            Place::Apps(u, d) if name.ends_with(".slice") => Child::Node(Place::Apps(u, d + 1)),
            Place::Apps(u, _) if name.ends_with(".scope") || name.ends_with(".service") => Child::Unit(u),
            _ => Child::Not,
        }
    }
}

/// Whether `name` is made of the characters systemd allows in a unit name
/// (`A–Z a–z 0–9 : - _ . \\ @`) and fits its length (255 bytes).
pub fn unit_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.' | b'\\' | b'@'))
}

/// The path of `name` below `parent`.
pub fn join(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// Why a tree directory is not watched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its manager has [`PER_MANAGER`] tree watches.
    Quota(u32),
    /// The tree has [`TREE_BOUND`] watches.
    Bound,
    /// The kernel refused it (its errno).
    Kernel(Option<i32>, String),
}

/// A watched directory: its roles (D1, R2-5).
#[derive(Debug, Default)]
pub struct Node {
    pub path: String,
    pub inode: u64,
    /// The tree role.
    pub place: Option<Place>,
    /// The dynamic attachments directly below it (15 D6).
    pub dynamic: BTreeSet<(Number, u64)>,
}

/// The watcher's bookkeeping.
#[derive(Debug, Default)]
pub struct Watching {
    /// The event stream is being read.
    pub running: bool,
    /// The watcher could not be created or stopped (`Some`): created again
    /// at that time, the dynamic attachments checked every minute and the
    /// tree walked every [`FALLBACK`] meanwhile.
    pub retry: Option<Instant>,
    retry_backoff: Duration,
    /// Why the watcher could not be created (its errno).
    pub error: Option<(Option<i32>, String)>,
    pub nodes: BTreeMap<i32, Node>,
    /// The tree's watched directories by path.
    pub tree: BTreeMap<String, i32>,
    /// Each dynamic attachment's parent watch.
    pub of: BTreeMap<(Number, u64), i32>,
    /// Attachments whose watch could not be added (retried each minute).
    pub unwatched: BTreeSet<(Number, u64)>,
    /// Attachments whose scope could not be read when an event or a check
    /// asked (inspected again each minute; an event is not repeated).
    pub unknown: BTreeSet<(Number, u64)>,
    /// Attachments to remove whose pin could not be removed yet (retried
    /// each minute, whatever their scope's state).
    pub removing: BTreeSet<(Number, u64)>,
    /// Descriptors whose watch ended with its directory, to forget.
    pub ended: Vec<i32>,
    /// `IN_IGNORED` events still due for descriptors PolyWAN removed: a
    /// late one never touches a descriptor given again since (R2-5).
    released: BTreeMap<i32, u32>,
    pub warned: bool,
    /// The tree is active.
    pub active: bool,
    /// Directories created below tree directories, to judge.
    created: Vec<(i32, String)>,
    /// Tree directories whose removal an event announced, to verify.
    check: BTreeSet<String>,
    /// Tree directories that could not be watched: walked every
    /// [`FALLBACK`].
    pub refused: BTreeMap<String, (Place, Refused)>,
    /// Per uid, where its truncated walk resumes.
    cursors: BTreeMap<u32, Vec<String>>,
    /// A full walk is due now.
    pub walk: bool,
    /// The next full walk.
    pub walk_at: Option<Instant>,
    last_walk: Option<Instant>,
    rewalk: Duration,
    last_overflow: Option<Instant>,
    /// Users whose too deeply nested slices were logged.
    deep: BTreeSet<u32>,
}

impl Watching {
    /// What an event left to do (a quiet event leaves nothing).
    pub fn pending(&self) -> (usize, usize, usize, bool) {
        (self.ended.len(), self.created.len(), self.check.len(), self.walk)
    }

    #[cfg(test)]
    pub fn cursors_of(&self, uid: u32) -> Option<&Vec<String>> {
        self.cursors.get(&uid)
    }

    fn tree_counts(&self) -> (usize, BTreeMap<u32, usize>) {
        let mut per = BTreeMap::new();
        let mut total = 0;
        for n in self.nodes.values() {
            if let Some(p) = n.place {
                total += 1;
                if p.managed()
                    && let Some(u) = p.uid()
                {
                    *per.entry(u).or_default() += 1;
                }
            }
        }
        (total, per)
    }

    /// The watcher stopped or could not be created: everything it watched
    /// is forgotten, and it is created again with FR-REC-5's backoff.
    pub fn lost(&mut self) {
        self.running = false;
        self.nodes.clear();
        self.tree.clear();
        self.of.clear();
        self.released.clear();
        self.created.clear();
        self.check.clear();
        self.refused.clear();
        self.ended.clear();
        self.retry_backoff = next_backoff(self.retry_backoff);
        self.retry = Some(Instant::now() + self.retry_backoff);
        if self.active {
            self.walk = true;
        }
    }

    /// The watcher was created.
    pub fn started(&mut self) {
        self.running = true;
        self.retry = None;
        self.retry_backoff = Duration::ZERO;
        self.error = None;
        self.cursors.clear();
        if self.active {
            self.walk = true;
        }
    }

    /// An overflow, or units left out of view: the tree walked again,
    /// rate-limited (C2).
    pub fn overflowed(&mut self) {
        let now = Instant::now();
        if self.last_overflow.is_none_or(|t| now.duration_since(t) > REWALK_MAX) {
            self.rewalk = REWALK_MIN;
        }
        self.last_overflow = Some(now);
        if !self.active {
            return;
        }
        let at = self.last_walk.map_or(now, |t| t + self.rewalk);
        if at <= now {
            self.walk = true;
        } else {
            self.walk_at = Some(self.walk_at.map_or(at, |w| w.min(at)));
        }
        self.rewalk = (self.rewalk * 2).min(REWALK_MAX);
    }
}

/// A walk's input: where it starts, what is watched already, the counts
/// the bounds apply to.
struct Plan {
    starts: Vec<(String, Place)>,
    known: BTreeMap<String, u64>,
    total: usize,
    per: BTreeMap<u32, usize>,
    cursors: BTreeMap<u32, Vec<String>>,
    watch: bool,
    full: bool,
}

/// A walk's result.
#[derive(Default)]
struct Walked {
    added: Vec<(String, Place, u64, i32)>,
    /// Known tree directories absent or holding another directory.
    gone: Vec<String>,
    units: Vec<(u32, String)>,
    refused: Vec<(String, Place, Refused)>,
    /// Per uid: `Some(cursor)` truncated there, `None` complete.
    cursors: BTreeMap<u32, Option<Vec<String>>>,
    /// Directories that could not be read (EACCES included).
    unreadable: usize,
    /// Users with a slice nested deeper than [`NESTED`].
    deep: BTreeSet<u32>,
}

/// A manager's structural nodes (the manager, its `app.slice` and
/// `app-graphical.slice`): watched whatever its quota, so that slices a
/// user nests never take their place (C2).
fn structural(place: Place) -> bool {
    matches!(place, Place::Manager(_) | Place::Apps(_, 0))
}

/// Whether the directory at `path` and its whole subtree sort before the
/// cursor (a resumed walk skips them).
fn before(path: &str, cursor: &[String]) -> bool {
    let c = cgroup::components(path).unwrap_or_default();
    // The cursor's directory or one above it: not wholly before it.
    let holds_cursor = c.len() <= cursor.len() && c.iter().zip(cursor).all(|(a, b)| *a == b.as_str());
    c.iter().copied().lt(cursor.iter().map(String::as_str)) && !holds_cursor
}

/// What a walk visits, in the order of the paths: a directory of the tree,
/// or a unit found below a watched slice.
enum Visit {
    Dir(String, Place),
    Unit(u32, String),
}

fn walk<K: Kernel>(k: &mut K, mut plan: Plan) -> Walked {
    let mut out = Walked::default();
    let mut visits: BTreeMap<u32, usize> = BTreeMap::new();
    let mut truncated = BTreeSet::new();
    let mut stack: Vec<Visit> = plan.starts.drain(..).rev().map(|(p, pl)| Visit::Dir(p, pl)).collect();
    let mut visited = BTreeSet::new();
    while let Some(v) = stack.pop() {
        let (path, uid) = match &v {
            Visit::Dir(p, place) => {
                visited.insert(p.clone());
                (p.clone(), place.uid())
            }
            Visit::Unit(u, p) => (p.clone(), Some(*u)),
        };
        // Units count in their user's bound like directories (a slice can
        // hold any number of them), in the same order, so that a resumed
        // walk skips exactly what the truncated one saw (C2).
        if let Some(u) = uid {
            if truncated.contains(&u) {
                continue;
            }
            if plan.full
                && let Some(c) = plan.cursors.get(&u)
                && before(&path, c)
            {
                continue;
            }
            let n = visits.entry(u).or_default();
            *n += 1;
            if *n > WALK_PER_UID {
                truncated.insert(u);
                let c = cgroup::components(&path)
                    .unwrap_or_default()
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                out.cursors.insert(u, Some(c));
                continue;
            }
        }
        let place = match v {
            Visit::Unit(u, p) => {
                out.units.push((u, p));
                continue;
            }
            Visit::Dir(_, place) => place,
        };
        let opened = if place == Place::Root {
            k.open_root()
        } else {
            k.open(&path)
        };
        let opened = match opened {
            Ok(o) => o,
            Err(OpenError::Io(_)) => {
                out.unreadable += 1;
                continue;
            }
            Err(_) => {
                if plan.known.contains_key(&path) {
                    out.gone.push(path);
                }
                continue;
            }
        };
        match plan.known.get(&path) {
            Some(inode) if *inode == opened.inode => {}
            known => {
                if known.is_some() {
                    out.gone.push(path.clone());
                }
                // Watched before it is enumerated (N1).
                if plan.watch {
                    let quota = place.managed()
                        && !structural(place)
                        && place
                            .uid()
                            .is_some_and(|u| plan.per.get(&u).copied().unwrap_or(0) >= PER_MANAGER);
                    let refused = if plan.total >= TREE_BOUND {
                        Some(Refused::Bound)
                    } else if quota {
                        place.uid().map(Refused::Quota)
                    } else {
                        match k.watch(&opened) {
                            Ok(wd) => {
                                plan.total += 1;
                                if place.managed()
                                    && let Some(u) = place.uid()
                                {
                                    *plan.per.entry(u).or_default() += 1;
                                }
                                out.added.push((path.clone(), place, opened.inode, wd));
                                None
                            }
                            Err(e) => Some(Refused::Kernel(e.raw_os_error(), e.to_string())),
                        }
                    };
                    if let Some(r) = refused {
                        out.refused.push((path.clone(), place, r));
                    }
                }
            }
        }
        let names = match k.children(&opened) {
            Ok(n) => n,
            Err(_) => {
                out.unreadable += 1;
                continue;
            }
        };
        for name in names.iter().rev() {
            match place.child(name) {
                Child::Node(p) => stack.push(Visit::Dir(join(&path, name), p)),
                Child::Unit(u) => stack.push(Visit::Unit(u, join(&path, name))),
                Child::Deep(u) => {
                    out.deep.insert(u);
                }
                Child::Not => {}
            }
        }
    }
    if plan.full {
        for u in visits.keys() {
            out.cursors.entry(*u).or_insert(None);
        }
        // A known directory the walk did not reach (its removal gave no
        // event, or its parent is gone): dropped by the identity rule only,
        // never for its absence from a truncated walk (C2).
        for (path, inode) in &plan.known {
            if visited.contains(path) {
                continue;
            }
            if replaced(k, path, *inode) {
                out.gone.push(path.clone());
            }
        }
    }
    out
}

impl<K: Kernel> Task<K> {
    /// Whether the tree is wanted (D2): a usable `application` or launcher
    /// group.
    pub(super) fn tree_wanted(&self) -> bool {
        self.setup.groups.iter().any(|g| g.dynamic() && self.setup.usable(g))
    }

    /// The work a watcher event can add, compared before and after one:
    /// an event that adds none needs no pass.
    #[allow(clippy::type_complexity)]
    pub(super) fn pending_work(
        &self,
    ) -> (
        bool,
        usize,
        (usize, usize, usize, bool),
        Option<Instant>,
        (usize, usize),
        usize,
    ) {
        (
            self.launch_all,
            self.launch_dirty.len(),
            self.watch.pending(),
            self.watch.walk_at,
            self.follow.pending(),
            // A wanted unit announced removed (F14).
            self.apps.wants.values().filter(|w| w.fresh).count(),
        )
    }

    /// Whether the watcher is needed: a launcher group, the tree, or a
    /// dynamic attachment to verify.
    pub(super) fn watcher_needed(&self) -> bool {
        self.setup.groups.iter().any(|g| g.launcher().is_some())
            || self.tree_wanted()
            || self.attachments.values().any(Attachment::dynamic)
    }

    /// A watcher event (D1); `false` when the watcher stopped.
    pub(super) fn on_watch_event(&mut self, e: Option<WatchEvent>) -> bool {
        match e {
            None | Some(WatchEvent::Failed(_)) => {
                let why = match e {
                    Some(WatchEvent::Failed(m)) => m,
                    _ => "it ended".into(),
                };
                tracing::warn!(
                    "the control group watcher stopped ({why}): it is created again; meanwhile ended scopes are found by a check every minute and applications by a walk every 30 s"
                );
                self.watcher_lost();
                self.launch_all = true;
                false
            }
            Some(WatchEvent::Overflow) => {
                tracing::info!("the control group watcher's queue overflowed: the scopes are checked and walked again");
                self.launch_all = true;
                self.watch.overflowed();
                // A lost `cgroup.events` change: every candidate judged again.
                self.follow_overflowed();
                true
            }
            Some(WatchEvent::Ignored(wd)) => {
                if let Some(n) = self.watch.released.get_mut(&wd) {
                    // The end of a watch PolyWAN removed.
                    *n -= 1;
                    if *n == 0 {
                        self.watch.released.remove(&wd);
                    }
                    return true;
                }
                if self.follow_ignored(wd) {
                    // Forgotten by the watcher too (F14).
                    self.watch.ended.push(wd);
                    return true;
                }
                // Its directory is gone (7.1), and what was below it.
                self.watch.ended.push(wd);
                let Some(n) = self.watch.nodes.get_mut(&wd) else {
                    return true;
                };
                for c in std::mem::take(&mut n.dynamic) {
                    self.watch.of.remove(&c);
                    self.launch_dirty.insert(c);
                }
                if n.place.is_some() {
                    // Dropped with its subtree by the check (an inode no
                    // directory has); one still there is watched again by
                    // the next walk.
                    n.inode = 0;
                    self.watch.check.insert(n.path.clone());
                } else {
                    self.watch.nodes.remove(&wd);
                }
                true
            }
            Some(WatchEvent::Modified(wd)) => {
                self.follow_modified(wd);
                true
            }
            Some(WatchEvent::Created { wd, name }) => {
                let Some(place) = self.watch.nodes.get(&wd).and_then(|n| n.place) else {
                    return true;
                };
                // A unit concerns an application group or following;
                // another changes nothing (no pass).
                let wanted = match place.child(&name) {
                    Child::Node(_) => true,
                    Child::Unit(u) => match apps::parse_unit(&name) {
                        Some(app) => self.app_group(&app.id).is_some() || self.follows(u, &app),
                        None => false,
                    },
                    Child::Deep(_) | Child::Not => false,
                };
                if wanted {
                    // Bounded while passes are held back: a walk finds them
                    // instead (F3).
                    if self.watch.created.len() < CREATED {
                        self.watch.created.push((wd, name));
                    } else {
                        self.watch.walk = true;
                    }
                }
                true
            }
            Some(WatchEvent::Deleted { wd, name }) => {
                if let Some(n) = self.watch.nodes.get(&wd) {
                    for c in &n.dynamic {
                        if self
                            .attachments
                            .get(c)
                            .is_some_and(|a| launch::last_component(&a.cgroup) == Some(name.as_str()))
                        {
                            self.launch_dirty.insert(*c);
                        }
                    }
                    if n.place.is_some() {
                        let p = join(&n.path, &name);
                        if self.watch.tree.contains_key(&p) {
                            self.watch.check.insert(p);
                        } else {
                            self.app_removed(&p);
                            self.follow_removed(&p);
                        }
                    }
                }
                true
            }
        }
    }

    /// The watcher stopped or could not be created.
    pub(super) fn watcher_lost(&mut self) {
        self.watch.lost();
        self.follow_lost();
    }

    /// Releases the tree role of the directory at `path` and of every tree
    /// directory below it; a directory left without a role is unwatched
    /// (N8: on 6.1 and 7.0 a removed directory's watch would stay).
    async fn drop_subtree(&mut self, path: &str) {
        let below: Vec<(String, i32)> = self
            .watch
            .tree
            .iter()
            .filter(|(p, _)| cgroup::at_or_below(p, path))
            .map(|(p, wd)| (p.clone(), *wd))
            .collect();
        let mut unwatch = Vec::new();
        for (p, wd) in below {
            self.watch.tree.remove(&p);
            if let Some(n) = self.watch.nodes.get_mut(&wd) {
                n.place = None;
                if n.dynamic.is_empty() {
                    self.watch.nodes.remove(&wd);
                    unwatch.push(wd);
                } else {
                    // The attachments below a removed directory are gone
                    // too: verified.
                    let keys: Vec<_> = n.dynamic.iter().copied().collect();
                    self.launch_dirty.extend(keys);
                }
            }
        }
        self.watch.refused.retain(|p, _| !cgroup::at_or_below(p, path));
        self.unwatch_all(unwatch).await;
    }

    /// Removes watches PolyWAN no longer needs; the `IN_IGNORED` each
    /// removal queues is expected (R2-5).
    pub(super) async fn unwatch_all(&mut self, wds: Vec<i32>) {
        if wds.is_empty() {
            return;
        }
        let removed = self
            .k(move |k| wds.into_iter().filter(|wd| k.unwatch(*wd)).collect::<Vec<_>>())
            .await;
        for wd in removed {
            *self.watch.released.entry(wd).or_default() += 1;
        }
    }

    /// The tree's part of a pass: verified removals, created directories,
    /// a full walk when due; the units found are judged.
    pub(super) async fn tree_pass(&mut self) {
        if !self.tree_wanted() {
            if self.watch.active {
                self.deactivate_tree().await;
            }
            self.clear_apps();
            self.refound.clear();
            if !self.follow.empty() {
                self.follow_clear().await;
            }
            return;
        }
        if !self.watch.active {
            self.watch.active = true;
            self.watch.walk = true;
        }
        if self.app_ids_changed() {
            self.watch.walk = true;
        }
        let checks: Vec<(String, u64)> = std::mem::take(&mut self.watch.check)
            .into_iter()
            .filter_map(|p| {
                let wd = self.watch.tree.get(&p)?;
                Some((p, self.watch.nodes.get(wd)?.inode))
            })
            .collect();
        if !checks.is_empty() {
            let gone = self
                .k(move |k| {
                    checks
                        .into_iter()
                        // Unreadable: kept, the walk verifies it.
                        .filter(|(p, inode)| replaced(k, p, *inode))
                        .map(|(p, _)| p)
                        .collect::<Vec<_>>()
                })
                .await;
            for p in gone {
                self.drop_subtree(&p).await;
            }
        }
        let mut starts = Vec::new();
        let mut units: Vec<(u32, String, bool)> = std::mem::take(&mut self.refound)
            .into_iter()
            .map(|(u, p)| (u, p, false))
            .collect();
        for (wd, name) in std::mem::take(&mut self.watch.created) {
            let Some(n) = self.watch.nodes.get(&wd) else {
                continue;
            };
            let Some(place) = n.place else {
                continue;
            };
            let path = join(&n.path, &name);
            match place.child(&name) {
                Child::Node(p) => starts.push((path, p)),
                Child::Unit(u) => units.push((u, path, true)),
                Child::Deep(_) | Child::Not => {}
            }
        }
        let full = std::mem::take(&mut self.watch.walk) || self.watch.walk_at.is_some_and(|t| t <= Instant::now());
        if full {
            starts = vec![("/".to_owned(), Place::Root)];
            self.watch.walk_at = None;
            self.watch.last_walk = Some(Instant::now());
        }
        if !starts.is_empty() {
            let walked = self.walk_from(starts, full).await;
            units.extend(walked.into_iter().map(|(u, p)| (u, p, false)));
        }
        if !units.is_empty() {
            units.sort();
            units.dedup_by(|a, b| a.1 == b.1);
            self.found_candidates(&units).await;
            self.found_units(units).await;
        }
        // The fallback walk while something is not watched.
        let fallback = !self.watch.running || !self.watch.refused.is_empty();
        if !self.watch.cursors.is_empty() {
            self.schedule_walk(REWALK_MIN);
        } else if fallback {
            self.schedule_walk(FALLBACK);
        }
    }

    fn schedule_walk(&mut self, after: Duration) {
        let at = Instant::now() + after;
        self.watch.walk_at = Some(self.watch.walk_at.map_or(at, |w| w.min(at)));
    }

    /// Walks from `starts`, watching what it finds; returns the units.
    async fn walk_from(&mut self, starts: Vec<(String, Place)>, full: bool) -> Vec<(u32, String)> {
        let (total, per) = self.watch.tree_counts();
        let known: BTreeMap<String, u64> = self
            .watch
            .tree
            .iter()
            .filter_map(|(p, wd)| Some((p.clone(), self.watch.nodes.get(wd)?.inode)))
            .collect();
        let plan = Plan {
            starts,
            known,
            total,
            per,
            cursors: self.watch.cursors.clone(),
            watch: self.watch.running,
            full,
        };
        let walked = self.k(move |k| walk(k, plan)).await;
        for p in &walked.gone {
            self.drop_subtree(p).await;
        }
        let mut stale = Vec::new();
        for (path, place, inode, wd) in walked.added {
            let node = self.watch.nodes.entry(wd).or_default();
            if node.inode != inode && (!node.dynamic.is_empty() || node.place.is_some()) {
                // A descriptor given again for another directory: the
                // former roles' attachments verified, its tree path
                // forgotten.
                stale.extend(std::mem::take(&mut node.dynamic));
                if node.place.take().is_some() {
                    let old = std::mem::take(&mut node.path);
                    self.watch.tree.remove(&old);
                }
            }
            let node = self.watch.nodes.entry(wd).or_default();
            node.path = path.clone();
            node.inode = inode;
            node.place = Some(place);
            self.watch.tree.insert(path.clone(), wd);
            self.watch.refused.remove(&path);
        }
        for c in stale {
            self.watch.of.remove(&c);
            self.launch_dirty.insert(c);
        }
        if full {
            // What a full walk did not refuse again is watched or gone,
            // except below a truncated user's (unknown, C2).
            let again: BTreeSet<&String> = walked.refused.iter().map(|r| &r.0).collect();
            let truncated: BTreeSet<u32> = walked
                .cursors
                .iter()
                .filter(|(_, c)| c.is_some())
                .map(|(u, _)| *u)
                .collect();
            // A resumed walk skipped what sorts before its user's cursor:
            // those entries stand (F4).
            let cursors = &self.watch.cursors;
            self.watch.refused.retain(|p, (place, _)| {
                again.contains(p)
                    || place
                        .uid()
                        .is_some_and(|u| truncated.contains(&u) || cursors.get(&u).is_some_and(|c| before(p, c)))
            });
        }
        for (path, place, why) in walked.refused {
            if let Some(r) = self.watch.refused.get_mut(&path) {
                *r = (place, why);
                continue;
            }
            // Logged once per user and cause while it lasts, and at most
            // [`REFUSED_PER_UID`] remembered per user: the status names the
            // user and the cause, and one is enough to keep the walk of
            // what is not watched (F4, C2).
            let same = |r: &Refused| std::mem::discriminant(r) == std::mem::discriminant(&why);
            let mine: Vec<&Refused> = self
                .watch
                .refused
                .values()
                .filter(|(p, _)| p.uid() == place.uid())
                .map(|(_, r)| r)
                .collect();
            if !mine.iter().any(|r| same(r)) {
                tracing::warn!("{}", refused_text(&path, &why));
            }
            if mine.len() < REFUSED_PER_UID {
                self.watch.refused.insert(path, (place, why));
            }
        }
        for u in walked.deep {
            if self.watch.deep.insert(u) {
                tracing::warn!(
                    "user {u} has slices nested more than {NESTED} levels below app.slice or app-graphical.slice: PolyWAN looks for applications at most {NESTED} levels deep, not below them"
                );
            }
        }
        for (u, c) in walked.cursors {
            match c {
                // Only a full walk resumes from a cursor: one truncated
                // below created directories never lets a full walk skip
                // what it did not visit; a full walk is due instead.
                Some(_) if !full => self.schedule_walk(REWALK_MIN),
                Some(c) => {
                    self.watch.cursors.insert(u, c);
                }
                None => {
                    self.watch.cursors.remove(&u);
                }
            }
        }
        if walked.unreadable > 0 {
            self.schedule_walk(FALLBACK);
        }
        walked.units
    }

    /// The tree is no longer wanted: its roles released (the dynamic
    /// attachments' watches stay).
    async fn deactivate_tree(&mut self) {
        self.drop_subtree("/").await;
        let w = &mut self.watch;
        w.active = false;
        w.created.clear();
        w.check.clear();
        w.refused.clear();
        w.cursors.clear();
        w.deep.clear();
        w.walk = false;
        w.walk_at = None;
    }

    /// The watch limits reached now, for the status (`scope_watch_limit`).
    pub(super) fn watch_limits(&self) -> Vec<WatchLimit> {
        let mut out = BTreeSet::new();
        if let Some((errno, detail)) = &self.watch.error {
            out.insert(limit_of(None, *errno, detail));
        }
        for (place, why) in self.watch.refused.values() {
            out.insert(match why {
                Refused::Quota(u) => WatchLimit {
                    uid: Some(*u),
                    cause: LimitCause::ManagerQuota,
                },
                Refused::Bound => WatchLimit {
                    uid: place.uid(),
                    cause: LimitCause::TreeBound,
                },
                Refused::Kernel(errno, detail) => limit_of(place.uid(), *errno, detail),
            });
        }
        out.into_iter().collect()
    }
}

fn limit_of(uid: Option<u32>, errno: Option<i32>, detail: &str) -> WatchLimit {
    let cause = match errno {
        Some(nix::libc::ENOSPC) => LimitCause::KernelWatches,
        Some(nix::libc::EMFILE | nix::libc::ENFILE) => LimitCause::Descriptors,
        _ => LimitCause::Other(detail.to_owned()),
    };
    WatchLimit { uid, cause }
}

fn refused_text(path: &str, why: &Refused) -> String {
    let what = match why {
        Refused::Quota(u) => format!("user {u}'s manager has {PER_MANAGER} watched slices"),
        Refused::Bound => format!("{TREE_BOUND} control groups are watched"),
        Refused::Kernel(Some(nix::libc::ENOSPC), _) => {
            "the kernel's inotify watches are exhausted (raise fs.inotify.max_user_watches)".to_owned()
        }
        Refused::Kernel(_, d) => d.clone(),
    };
    format!(
        "{path} cannot be watched ({what}), nor other slices of this user's for the same reason: the applications below them are found by a walk every 30 s"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d2_places() {
        use Child::*;
        use Place::*;
        assert_eq!(Root.child("user.slice"), Node(Users));
        assert_eq!(Root.child("system.slice"), Not);
        assert_eq!(Users.child("user-1000.slice"), Node(User(1000)));
        assert_eq!(Users.child("user-01000.slice"), Not);
        assert_eq!(User(1000).child("user@1000.service"), Node(Manager(1000)));
        assert_eq!(User(1000).child("user@1001.service"), Not);
        assert_eq!(User(1000).child("session-3.scope"), Not);
        assert_eq!(Manager(7).child("app.slice"), Node(Apps(7, 0)));
        assert_eq!(Manager(7).child("app-graphical.slice"), Node(Apps(7, 0)));
        assert_eq!(Manager(7).child("session.slice"), Not);
        assert_eq!(Manager(7).child("init.scope"), Not);
        assert_eq!(Apps(7, 0).child(r"app-dbus\x2d:1.9.slice"), Node(Apps(7, 1)));
        assert_eq!(Apps(7, 0).child("app-x-1.scope"), Unit(7));
        assert_eq!(Apps(7, 0).child("dbus-:1.9-x@0.service"), Unit(7));
        assert_eq!(Apps(7, 0).child("cgroup.procs"), Not);
        // H1, M1: slices nested at most NESTED deep, names of unit
        // characters only.
        assert_eq!(Apps(7, NESTED - 1).child("a.slice"), Node(Apps(7, NESTED)));
        assert_eq!(Apps(7, NESTED).child("a.slice"), Deep(7));
        assert_eq!(Apps(7, NESTED).child("app-x-1.scope"), Unit(7));
        assert_eq!(Apps(7, 0).child("a b.slice"), Not);
        assert_eq!(Apps(7, 0).child("app-x\u{1b}[2A-1.scope"), Not);
        assert_eq!(Apps(7, 0).child(&format!("{}.slice", "a".repeat(250))), Not);
        assert!(unit_name(r"app-org.gnome.Nautilus@x\x2dy.service"));
        assert_eq!(join("/", "user.slice"), "/user.slice");
        assert_eq!(join("/user.slice", "user-1.slice"), "/user.slice/user-1.slice");
    }

    #[test]
    fn c2_resumed_walks_skip_what_sorts_before() {
        let c: Vec<String> = ["user.slice", "user-1.slice", "user@1.service", "app.slice", "b.slice"]
            .map(str::to_owned)
            .to_vec();
        assert!(before("/user.slice/user-1.slice/user@1.service/app.slice/a.slice", &c));
        // An ancestor of the cursor and what sorts after it are visited.
        assert!(!before("/user.slice/user-1.slice/user@1.service/app.slice", &c));
        assert!(!before("/user.slice/user-1.slice/user@1.service/app.slice/b.slice", &c));
        assert!(!before("/user.slice/user-1.slice/user@1.service/app.slice/c.slice", &c));
    }
}
