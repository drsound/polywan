//! The groups task (FR-GRP-1, design note 14 D2, C2): one strictly serial
//! task on the I/O runtime, never the routing executor, that owns the
//! group programs, links and pins. It keeps the attachments the
//! configuration and the system manager's resolutions call for, and
//! publishes a [`Snapshot`] to the State (`inbox::Item::Groups`), which
//! derives the status section, the findings, the events and the metrics.
//!
//! Its kernel and file-system work goes through [`Kernel`], each call in
//! `spawn_blocking` and awaited before the next one, so that a command is
//! never interleaved with another's attachment.
//!
//! - **Start.** The pins are inventoried before any is adopted or removed:
//!   abandoned test pins are removed, files that are not PolyWAN's are left
//!   and reported (`foreign_bpf_pin`), group pins wait for their group's
//!   resolution. A pin is adopted only when its link is attached, as a
//!   socket-creation link, to the control group resolved and opened for its
//!   group now, running PolyWAN's program for the group's value now (D4);
//!   a pin whose link cannot be read completely is kept and inspected again
//!   ("coverage unknown"); the others are removed. An adopted pin without a
//!   record is "coverage unknown" (D9).
//! - **Reconciliation.** Each pass (a configuration, a resolution, a
//!   retry, a full reconciliation) verifies the attachments kept (their
//!   control group still the one resolved, by identity), removes those no
//!   group needs any more before it makes new ones (capacity, D9), refuses
//!   an attachment that would nest with another group's (the existing one
//!   stays, `group_conflict`), and attaches through the opened directory:
//!   attach, pin, record. A failure is reported once per control group and
//!   cause and retried with exponential backoff from 1 s to 60 s (FR-REC-5).
//! - **Precedence of `unit` groups** (FR-GRP-1). A usable `unit` group
//!   wins over the attachments of `application` and launcher groups on the
//!   control group its own attachment is on, or below it: while that
//!   attachment exists none is made there (a launch is refused with
//!   `covered_by_unit`, an application is shown as covered), and those
//!   that exist are removed once the unit's pin exists, never before, so
//!   that new sockets are marked throughout (the ancestor's program runs
//!   last). Only the unit's own attachment covers: before it exists (the
//!   system manager not answering, the attachment failing or waiting for
//!   its retry, a pin not judged yet) applications are attached, launches
//!   accepted and their pins adopted as without the unit, and a control
//!   group that holds PolyWAN is never attached, so it covers nothing. Two
//!   `unit` groups, and two dynamic ones, conflict as above.
//! - **Availability.** Nothing is attached, inspected or loaded unless the
//!   test's result is `available`; a missing feature removes the group pins
//!   by unlinking only (no `bpf()` call, F1); a transient result keeps them
//!   and the test is run again with the same backoff. Groups selected by
//!   `unit` also need the system bus: without its socket they are
//!   unavailable (their pins removed), while a bus or manager that does not
//!   answer only suspends their reconciliation (the attachments stay).
//! - **PolyWAN's own control group** (night decision 40 (c)). A `unit`
//!   group's control group that holds PolyWAN itself is never attached,
//!   whatever the startup's or the reload's checks could see (the system
//!   manager may not have answered them in time): not attached, a pin on it
//!   found at start removed, an attachment kept detached once it holds
//!   PolyWAN, a handshake for it refused; the status shows it as
//!   `config_invalid`. PolyWAN's control group is read once; while it
//!   cannot be read nothing of a `unit` group is attached (never open).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use super::avail::{self, Missing};
use super::cgroup::{self, OpenError, Opened};
use super::effective::{self, Failed};
use super::handshake::{self, Outcome};
use super::manager::{Link, Manager, Unit, Units};
use super::pins::{self, Expected, Inspection, Inventory, Name, Verdict};
use super::program;
use crate::doc::{AttachmentFailure, UnattachedReason};
use crate::model::{FieldValue, FwMask, GroupKey, Number};

/// At most this many control groups are attached at once (FR-GRP-1, an
/// implementation bound).
pub const CAPACITY: usize = 4096;

/// The attachment record's file in the runtime directory (D9, IMPL-5).
pub const RECORD: &str = "attachments.json";

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Whether the control group at `path` is gone (an unreadable one is not).
fn gone<K: Kernel + ?Sized>(k: &mut K, path: &str) -> bool {
    matches!(k.open(path), Err(OpenError::Gone | OpenError::BadPath))
}

/// Whether `path` no longer designates the directory `inode`: gone or
/// replaced (15's identity rule); an unreadable one is kept.
fn replaced<K: Kernel + ?Sized>(k: &mut K, path: &str, inode: u64) -> bool {
    match k.open(path) {
        Ok(o) => o.inode != inode,
        Err(OpenError::Io(_)) => false,
        Err(_) => true,
    }
}

/// FR-REC-5's next delay after `last` (zero: none yet).
fn next_backoff(last: Duration) -> Duration {
    if last.is_zero() {
        BACKOFF_MIN
    } else {
        (last * 2).min(BACKOFF_MAX)
    }
}

/// A group of the configuration, as the task needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSpec {
    pub key: GroupKey,
    pub number: Number,
    /// Whether a policy selecting the group is terminal.
    pub terminal: bool,
}

impl GroupSpec {
    /// The unit a `unit` group names.
    pub fn unit(&self) -> Option<&str> {
        match &self.key {
            GroupKey::Unit(u) => Some(u),
            _ => None,
        }
    }

    pub fn is_slice(&self) -> bool {
        self.unit().is_some_and(|u| u.ends_with(".slice"))
    }

    pub fn is_service(&self) -> bool {
        self.unit().is_some_and(|u| u.ends_with(".service"))
    }

    /// A launcher or `application` group (`GroupKey::dynamic`).
    pub fn dynamic(&self) -> bool {
        self.key.dynamic()
    }

    /// The launcher group's name (FR-GRP-3).
    pub fn launcher(&self) -> Option<&str> {
        self.key.launcher()
    }

    fn value(&self) -> FieldValue {
        FieldValue::group(self.number)
    }
}

/// The availability test's result (FR-GRP-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// A missing feature: groups are unavailable until the next start or
    /// reload.
    Unavailable {
        missing: Missing,
        reason: String,
    },
    /// Memory exhaustion, a busy resource, a test that did not finish:
    /// retried.
    Transient {
        reason: String,
    },
}

impl Availability {
    /// The parent's reading of a test.
    pub fn of(o: &avail::Outcome) -> Availability {
        match (&o.groups, o.bpf_allowed) {
            (Some(avail::Groups::Available), _) => Availability::Available,
            (Some(avail::Groups::Unavailable { missing, reason }), _) => Availability::Unavailable {
                missing: *missing,
                reason: reason.clone(),
            },
            (Some(avail::Groups::Transient { reason }), _) => Availability::Transient { reason: reason.clone() },
            (None, Some(false)) => Availability::Unavailable {
                missing: Missing::BpfFiltered,
                reason: "the test was killed by the service's system-call filter".into(),
            },
            (None, _) => Availability::Transient {
                reason: "the test ended without a result".into(),
            },
        }
    }

    /// The message's reason and remedy.
    pub fn text(&self) -> Option<String> {
        match self {
            Availability::Available => None,
            Availability::Unavailable { missing, reason } => Some(format!("{}: {reason}", missing.remedy())),
            Availability::Transient { reason } => Some(format!("{reason} (retried)")),
        }
    }
}

/// Which invocation produced a test's result (FR-API-6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invocation {
    Startup,
    Reload,
    Retry,
}

impl Invocation {
    pub fn word(self) -> &'static str {
        match self {
            Invocation::Startup => "startup",
            Invocation::Reload => "reload",
            Invocation::Retry => "retry",
        }
    }
}

/// A test's result with the invocation that produced it and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tested {
    pub availability: Availability,
    pub invocation: Invocation,
    pub at: String,
}

/// What the configuration asks of the task (startup and each applied
/// reload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    pub mask: FwMask,
    pub groups: Vec<GroupSpec>,
    /// The test's result; `None` when the configuration has no groups.
    pub tested: Option<Tested>,
    /// The system bus's socket was absent when the configuration was
    /// applied: the `unit` groups alone are unavailable.
    pub bus_missing: bool,
    /// The handshake each registered service must have (FR-GRP-2), by
    /// name: `effective::expected`'s.
    pub expected: BTreeMap<String, effective::Expected>,
}

impl Setup {
    /// What the status shows until the groups task's first publication:
    /// the startup test's outcome and every group, nothing attached yet
    /// (a `unit` group's unit pending), rather than "not tested".
    pub fn seed(&self) -> Snapshot {
        Snapshot {
            tested: self.tested.clone(),
            bus_missing: self.bus_missing && self.has_units(),
            groups: self
                .groups
                .iter()
                .map(|g| GroupView {
                    key: g.key.clone(),
                    number: g.number,
                    designates: None,
                    attached: Vec::new(),
                    pending: g.unit().map(str::to_owned).into_iter().collect(),
                    failed: Vec::new(),
                    covered: Vec::new(),
                })
                .collect(),
            ..Snapshot::default()
        }
    }

    pub fn has_units(&self) -> bool {
        self.groups.iter().any(|g| g.unit().is_some())
    }

    pub fn available(&self) -> bool {
        matches!(
            self.tested,
            Some(Tested {
                availability: Availability::Available,
                ..
            })
        )
    }

    /// Whether the group can be attached now, as far as the test and the
    /// bus go.
    pub fn usable(&self, g: &GroupSpec) -> bool {
        self.available() && !(self.bus_missing && g.unit().is_some())
    }

    /// Why groups are unavailable, with the remedy (a handshake's message).
    pub fn unavailable_text(&self) -> String {
        if self.bus_missing {
            format!(
                "the system message bus's socket {} does not exist: install and enable D-Bus, then restart PolyWAN",
                super::manager::BUS_SOCKET
            )
        } else {
            self.tested
                .as_ref()
                .and_then(|t| t.availability.text())
                .unwrap_or_else(|| "groups were not tested".to_owned())
        }
    }
}

/// What a handshake reads of the task before it resolves the unit: the
/// configuration's groups with the test's result, and the system manager
/// connection.
#[derive(Clone)]
pub struct View {
    pub setup: Setup,
    pub manager: Option<Manager>,
}

/// A check of the effective handshakes owed (FR-GRP-2).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owed {
    Startup,
    /// `changed`: the services whose expected handshake the reload added
    /// or changed (none deregistered: they have no handshake to check),
    /// and whether any changed at all (a deregistration too).
    Reload {
        seq: u64,
        changed: bool,
        services: BTreeSet<String>,
    },
}

/// A service's last handshake as answered (FR-GRP-2): the status names one
/// kept from starting, and an unattached one's reason.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Answered {
    outcome: Outcome,
    fail_closed: bool,
    /// The control group ID of the start it answered, when resolved.
    incarnation: Option<u64>,
    /// The unit was seen without a control group since (that start ended).
    gone: bool,
}

impl Answered {
    pub fn new(outcome: Outcome, fail_closed: bool, incarnation: Option<u64>) -> Answered {
        Answered {
            outcome,
            fail_closed,
            incarnation: incarnation.filter(|i| *i != 0),
            gone: false,
        }
    }

    /// Whether `unit` shows the service run since the answer: active, or a
    /// later start (another control group, or one after a stop). The
    /// refused start's own control group, still there while it fails,
    /// does not count.
    fn ran_since(&self, unit: &Unit) -> bool {
        unit.control_group.is_some()
            && (self.gone
                || unit.active_state == "active"
                || self
                    .incarnation
                    .is_some_and(|i| unit.control_group_id != 0 && unit.control_group_id != i))
    }
}

/// An attachment PolyWAN holds: a pinned link.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Attachment {
    group: Number,
    key: GroupKey,
    /// The control group's path when attached (hierarchy-relative).
    cgroup: String,
    /// The kernel's 64-bit control group ID, from the link.
    cgroup_id: u64,
    pin: PathBuf,
    /// Made while the unit was running (its older sockets are unmarked).
    in_place: bool,
    /// Adopted without a record after a crash (D9).
    coverage_unknown: bool,
    since: String,
    /// What made a launcher group's attachment (16 D6); `None` for the
    /// others, and for a launch adopted without its data.
    origin: Option<Origin>,
}

/// What made a launcher group's attachment (design note 16 D6, C7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// `polywan launch`: the launched process, which following needs.
    Launch {
        uid: u32,
        /// The manager's control group (`system` for root's launches).
        manager: String,
        pid: u32,
        start_time: u64,
    },
    /// `attach NAME --pid`: never followed (by design, C7).
    Pid,
    /// Followed from the launch whose scope had this control group ID.
    Followed { launch: u64 },
}

/// A launch whose following cannot continue after a restart of the daemon
/// (`launch_not_followable`, FR-GRP-5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotFollowable {
    pub group: GroupKey,
    pub cgroup: String,
    pub reason: NotFollowableReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotFollowableReason {
    /// Its record could not be written (ended by a later write).
    Unrecorded,
    /// Adopted at a start without its launch's data.
    RecordMissing,
    /// The in-memory following data's bound was reached (R2-2).
    Bound,
}

impl Attachment {
    /// A launcher or `application` group's attachment (FR-GRP-3,
    /// FR-GRP-4): made for a scope of a user manager, verified by the
    /// watcher's events rather than by every pass (15 D7 a, 16 D4).
    fn dynamic(&self) -> bool {
        self.key.dynamic()
    }
}

/// One attachment in the record file (D9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordEntry {
    pub group: String,
    pub number: u8,
    pub cgroup: String,
    pub cgroup_id: u64,
    pub in_place: bool,
    /// Adopted without a record (D9): kept across later restarts until a
    /// handshake proves the link before the service's main process.
    #[serde(default)]
    pub coverage_unknown: bool,
    pub since: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub attachments: Vec<RecordEntry>,
}

/// An attachment that failed: what, why, until when it waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub key: GroupKey,
    pub number: Number,
    pub unit: Option<String>,
    pub cgroup: String,
    pub reason: AttachmentFailure,
    pub errno: Option<i32>,
    pub detail: String,
}

/// Two groups whose control groups are the same or nested (FR-GRP-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// The group whose attachment was not made.
    pub group: GroupKey,
    pub cgroup: String,
    /// The group whose attachment stays.
    pub with: GroupKey,
    pub with_cgroup: String,
}

/// A control group of an `application` or launcher group that a `unit`
/// group covers (FR-GRP-1, the precedence of `unit` groups): not attached,
/// or its attachment removed, the unit's policy applying there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveredView {
    pub cgroup: String,
    /// The `unit` group that covers it.
    pub by: GroupKey,
}

/// A launch, `--pid` or followed scope left to the `unit` group that
/// covers it (its attachment removed, or its pin not adopted): shown under
/// its group while the scope lives and the cover lasts. It is not attached
/// again (FR-GRP-1: no attachment is made on a launch's behalf).
#[derive(Clone, Debug, PartialEq, Eq)]
struct CoveredLaunch {
    group: Number,
    /// The scope's control group ID when it was attached.
    cgroup_id: u64,
    by: GroupKey,
}

/// A control group attached for a group, as published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedView {
    pub cgroup: String,
    pub unit: Option<String>,
    pub in_place: bool,
    pub coverage_unknown: bool,
    pub since: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupView {
    pub key: GroupKey,
    pub number: Number,
    /// For a `unit` group, the unit its name designates now (an alias's
    /// target), `None` while the manager has not resolved it (FR-API-6).
    pub designates: Option<String>,
    pub attached: Vec<AttachedView>,
    /// Control groups resolved but not attached yet, or units not resolved.
    pub pending: Vec<String>,
    pub failed: Vec<String>,
    /// An `application` or launcher group's control groups that a `unit`
    /// group covers (FR-GRP-1).
    pub covered: Vec<CoveredView>,
}

/// A registered service's attachment (FR-API-6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceAttachment {
    Attached,
    AttachedInPlace,
    CoverageUnknown,
    Unattached(Option<UnattachedReason>),
    /// Its last handshake's answer stopped it (refused, or not attached
    /// with `--fail-closed`), and it has not run since.
    KeptFromStarting,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceView {
    pub unit: String,
    pub key: GroupKey,
    pub terminal: bool,
    pub attachment: ServiceAttachment,
    /// Its effective handshake, once read (FR-GRP-2).
    pub handshake: Option<effective::State>,
}

/// What the task publishes after each pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub tested: Option<Tested>,
    pub bus_missing: bool,
    /// The system manager connection, when `unit` groups need it.
    pub link: Option<Link>,
    pub groups: Vec<GroupView>,
    pub services: Vec<ServiceView>,
    pub conflicts: Vec<Conflict>,
    pub failures: Vec<Failure>,
    /// Pins kept because their link could not be read (path, reason).
    pub unknown: Vec<(String, String)>,
    /// Files in the pins directory that are not PolyWAN's (found at start).
    pub foreign: Vec<String>,
    /// Per group key: failed attachments since the start (FR-MET-2).
    pub failures_total: BTreeMap<String, u64>,
    /// The record file could not be written (its error).
    pub record_error: Option<String>,
    /// `unit` groups left unattached because they hold PolyWAN itself.
    pub holds_own: Vec<HoldsOwn>,
    /// The watch limits reached (`scope_watch_limit`, FR-GRP-4).
    pub watch_limits: Vec<WatchLimit>,
    /// Launches whose following cannot continue after a restart
    /// (`launch_not_followable`, FR-GRP-5).
    pub not_followable: Vec<NotFollowable>,
    /// Scopes proven a launch's and not followed (`launch_not_followed`).
    pub not_followed: Vec<NotFollowed>,
    /// Scopes no launch explains (`unmatched_scope`).
    pub unmatched: Vec<UnmatchedScope>,
}

/// A scope proven a launch's that could not be followed
/// (`launch_not_followed`, FR-GRP-5, design note 16 D7 (c)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotFollowed {
    pub group: GroupKey,
    /// The launch's uid.
    pub uid: u32,
    /// The launch's scope.
    pub launch: String,
    pub scope: String,
    /// The process to attach (`polywan attach NAME --pid PID`).
    pub pid: u32,
    pub reason: NotFollowedReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotFollowedReason {
    /// Another group's attachment stays (FR-GRP-1).
    Conflict {
        with: GroupKey,
        with_cgroup: String,
    },
    Capacity(String),
    Failed(String),
}

impl std::fmt::Display for NotFollowedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotFollowedReason::Conflict { with, with_cgroup } => {
                write!(f, "{with_cgroup} belongs to {with}")
            }
            NotFollowedReason::Capacity(d) | NotFollowedReason::Failed(d) => f.write_str(d),
        }
    }
}

/// A scope that appeared within a minute of a launch of its user and
/// that no launch explains (`unmatched_scope`, FR-GRP-5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmatchedScope {
    pub uid: u32,
    pub scope: String,
    /// The PID its name gives (none for Snap's).
    pub pid: Option<u32>,
}

/// A watch limit reached (design note 16 D2, C2, F8): the scopes below are
/// found by a walk every 30 s while it lasts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WatchLimit {
    /// The user whose manager reached it, when it is one user's.
    pub uid: Option<u32>,
    pub cause: LimitCause,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LimitCause {
    /// A user manager's quota of watched slices.
    ManagerQuota,
    /// PolyWAN's bound on watched control groups.
    TreeBound,
    /// `ENOSPC`: `fs.inotify.max_user_watches`.
    KernelWatches,
    /// `EMFILE`/`ENFILE`: `fs.inotify.max_user_instances` or the process's
    /// descriptor limit.
    Descriptors,
    Other(String),
}

/// A `unit` group's control group that holds PolyWAN itself, left
/// unattached (night decision 40 (c)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldsOwn {
    pub group: GroupKey,
    pub cgroup: String,
    /// PolyWAN's own control group.
    pub own: String,
}

/// Whether the control group at `path` holds PolyWAN, whose own control
/// group is `own`; an unknown one is taken as held (never open).
fn holds_own(own: Option<&str>, path: &str) -> bool {
    own.is_none_or(|o| cgroup::at_or_below(o, path))
}

/// What the State receives: the snapshot and the failures to report as
/// events (each once).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub snapshot: Snapshot,
    pub new_failures: Vec<Failure>,
    /// A reload's handshakes checked (its sequence and the failed steps:
    /// mismatches, a failed manager reload), for its answer (FR-CFG-7).
    pub confirmed: Option<(u64, Vec<Failed>)>,
}

/// An attachment that could not be made.
#[derive(Debug)]
pub struct AttachError {
    pub errno: Option<i32>,
    pub detail: String,
}

/// The kernel and file-system side of the task (a fake in the tests).
pub trait Kernel: Send + 'static {
    fn inventory(&mut self) -> io::Result<Inventory>;
    fn remove_abandoned_tests(&mut self, inv: &Inventory);
    /// The tag of PolyWAN's program for `value` (loaded and kept).
    fn tag(&mut self, value: FieldValue) -> Result<u64, String>;
    fn open(&mut self, path: &str) -> Result<Opened, OpenError>;
    fn inspect(&mut self, pin: &Path) -> Inspection;
    /// Attaches PolyWAN's program for `value` to `cg` and pins the link;
    /// returns the pin and the control group's 64-bit ID.
    fn attach(&mut self, group: Number, value: FieldValue, cg: &Opened) -> Result<(PathBuf, u64), AttachError>;
    fn remove(&mut self, pin: &Path) -> io::Result<()>;
    fn write_record(&mut self, record: &Record) -> Result<(), String>;
    fn read_record(&mut self) -> Option<Record>;
    /// Attaches PolyWAN's program for `value` to `cg` and holds the link
    /// unpinned (a launch's order: attach, record, pin; design note 15
    /// D5); returns the control group's full ID as the link reports it,
    /// checked to designate `cg`.
    fn attach_held(&mut self, value: FieldValue, cg: &Opened) -> Result<u64, AttachError>;
    /// Pins the held link as `group`'s for `cgroup_id`; on a failure the
    /// link is dropped, which detaches it.
    fn pin_held(&mut self, group: Number, cgroup_id: u64) -> Result<PathBuf, AttachError>;
    /// Drops the held link, which detaches it.
    fn drop_held(&mut self);
    /// The paths of the control groups with these IDs (D5's walk).
    fn find(&mut self, ids: &BTreeSet<u64>) -> Result<BTreeMap<u64, String>, String>;
    /// PolyWAN's own control group.
    fn own_cgroup(&mut self) -> Option<String>;
    /// The hierarchy's root, opened (design note 16 R2-5).
    fn open_root(&mut self) -> Result<Opened, OpenError>;
    /// The names of the sub-directories of `dir`, sorted (16 D2).
    fn children(&mut self, dir: &Opened) -> io::Result<Vec<String>>;
    /// Watches the directory `dir` for its sub-directories' creation and
    /// removal (16 D1: one mask for every use); returns the watch
    /// descriptor (the same for the same directory).
    fn watch(&mut self, dir: &Opened) -> io::Result<i32>;
    /// Watches the `cgroup.events` file of `dir` for changes (16 R2-4: a
    /// candidate's population); returns the watch descriptor.
    fn watch_events(&mut self, dir: &Opened) -> io::Result<i32>;
    /// Removes a watch; `true` when the kernel removed it (and queued its
    /// `IN_IGNORED`).
    fn unwatch(&mut self, wd: i32) -> bool;
    /// A process now (16 D5); `Ok(None)` when it does not exist.
    fn process(&mut self, pid: u32) -> io::Result<Option<cgroup::ProcInfo>>;
    /// A process's parent and start time now (its `stat` alone); `Ok(None)`
    /// when it does not exist.
    fn stat(&mut self, pid: u32) -> io::Result<Option<(u32, u64)>>;
    /// The processes of the opened control group, at most `max`.
    fn procs(&mut self, dir: &Opened, max: usize) -> io::Result<Vec<u32>>;
    /// The watcher's events; the error when it cannot be created.
    fn events(&mut self) -> io::Result<WatchStream>;
    /// Releases the watcher after its events stopped.
    fn stop_watching(&mut self) {}
}

/// An event of the launch scopes' watcher (D6), by watch descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchEvent {
    /// A sub-directory named `name` of the watched directory was created.
    Created { wd: i32, name: String },
    /// A sub-directory named `name` of the watched directory was removed.
    Deleted { wd: i32, name: String },
    /// A watched `cgroup.events` file changed (16 R2-4).
    Modified(i32),
    /// The watch ended (its directory removed).
    Ignored(i32),
    /// Events were lost.
    Overflow,
    /// The watcher cannot be read any more.
    Failed(String),
}

pub type WatchStream = std::pin::Pin<Box<dyn futures_util::Stream<Item = WatchEvent> + Send>>;

/// The walk for unrecorded launch pins visits at most this many control
/// groups (D5, C6).
pub const WALK_LIMIT: usize = 65_536;

/// The real kernel: aya's loader, bpffs pins, the runtime directory.
pub struct Real {
    mask: FwMask,
    programs: BTreeMap<u8, program::Loaded>,
    record: PathBuf,
    held: Option<aya::programs::links::FdLink>,
    watches: Option<inotify::Watches>,
    wds: BTreeMap<i32, inotify::WatchDescriptor>,
}

impl Real {
    pub fn new(mask: FwMask, runtime_dir: &Path) -> Real {
        Real {
            mask,
            programs: BTreeMap::new(),
            record: runtime_dir.join(RECORD),
            held: None,
            watches: None,
            wds: BTreeMap::new(),
        }
    }

    fn loaded(&mut self, value: FieldValue) -> Result<&mut program::Loaded, program::Error> {
        if !self.programs.contains_key(&value.get()) {
            let p = program::load_group(self.mask, value)?;
            self.programs.insert(value.get(), p);
        }
        Ok(self.programs.get_mut(&value.get()).expect("inserted above"))
    }
}

impl Kernel for Real {
    fn inventory(&mut self) -> io::Result<Inventory> {
        pins::inventory()
    }

    fn remove_abandoned_tests(&mut self, inv: &Inventory) {
        for e in pins::remove_abandoned_tests(inv) {
            tracing::warn!("{e}");
        }
    }

    fn tag(&mut self, value: FieldValue) -> Result<u64, String> {
        self.loaded(value).map(|p| p.tag()).map_err(|e| e.to_string())
    }

    fn open(&mut self, path: &str) -> Result<Opened, OpenError> {
        cgroup::open(path)
    }

    fn inspect(&mut self, pin: &Path) -> Inspection {
        pins::inspect(pin)
    }

    fn attach(&mut self, group: Number, value: FieldValue, cg: &Opened) -> Result<(PathBuf, u64), AttachError> {
        // A link that fails its pinning is dropped, which detaches it: no
        // attachment without its pin (FR-GRP-1).
        let id = self.attach_held(value, cg)?;
        let pin = self.pin_held(group, id)?;
        Ok((pin, id))
    }

    fn remove(&mut self, pin: &Path) -> io::Result<()> {
        pins::remove(pin)
    }

    fn write_record(&mut self, record: &Record) -> Result<(), String> {
        crate::state::file::write(&self.record, crate::state::file::Kind::Attachment, record).map_err(|e| e.to_string())
    }

    fn read_record(&mut self) -> Option<Record> {
        match crate::state::file::read_current::<Record>(&self.record, crate::state::file::Kind::Attachment) {
            Ok(r) => r,
            Err(e) => {
                // IMPL-5: a data file of another format is discarded with
                // one log line; its attachments become "coverage unknown".
                tracing::warn!("the attachment record is not used: {e}");
                None
            }
        }
    }

    fn attach_held(&mut self, value: FieldValue, cg: &Opened) -> Result<u64, AttachError> {
        let error = |e: program::Error| AttachError {
            errno: e.errno(),
            detail: e.to_string(),
        };
        pins::ensure_dir().map_err(|e| AttachError {
            errno: None,
            detail: e.to_string(),
        })?;
        self.held = None;
        let link = self.loaded(value).map_err(error)?.attach(&cg.dir).map_err(error)?;
        let id = pins::link_designates(&link, cg.inode).map_err(|detail| AttachError { errno: None, detail })?;
        self.held = Some(link);
        Ok(id)
    }

    fn pin_held(&mut self, group: Number, cgroup_id: u64) -> Result<PathBuf, AttachError> {
        let link = self.held.take().ok_or_else(|| AttachError {
            errno: None,
            detail: "no link is held".into(),
        })?;
        pins::pin_named_in(pins::dir(), link, group, cgroup_id).map_err(|detail| AttachError { errno: None, detail })
    }

    fn drop_held(&mut self) {
        self.held = None;
    }

    fn find(&mut self, ids: &BTreeSet<u64>) -> Result<BTreeMap<u64, String>, String> {
        cgroup::find(ids, WALK_LIMIT)
    }

    fn own_cgroup(&mut self) -> Option<String> {
        cgroup::own()
    }

    fn open_root(&mut self) -> Result<Opened, OpenError> {
        cgroup::open_hierarchy_root()
    }

    fn children(&mut self, dir: &Opened) -> io::Result<Vec<String>> {
        cgroup::children(dir)
    }

    fn watch(&mut self, dir: &Opened) -> io::Result<i32> {
        use std::os::fd::AsRawFd;
        let watches = self
            .watches
            .as_mut()
            .ok_or_else(|| io::Error::other("the watcher is not running"))?;
        // Through the opened descriptor: the directory whose identity was
        // read, never a path that may designate a newer one (C7).
        let wd = watches.add(
            format!("/proc/self/fd/{}", dir.dir.as_raw_fd()),
            inotify::WatchMask::CREATE | inotify::WatchMask::DELETE | inotify::WatchMask::ONLYDIR,
        )?;
        let id = wd.get_watch_descriptor_id();
        self.wds.insert(id, wd);
        Ok(id)
    }

    fn watch_events(&mut self, dir: &Opened) -> io::Result<i32> {
        use std::os::fd::AsRawFd;
        let watches = self
            .watches
            .as_mut()
            .ok_or_else(|| io::Error::other("the watcher is not running"))?;
        let wd = watches.add(
            format!("/proc/self/fd/{}/cgroup.events", dir.dir.as_raw_fd()),
            inotify::WatchMask::MODIFY,
        )?;
        let id = wd.get_watch_descriptor_id();
        self.wds.insert(id, wd);
        Ok(id)
    }

    fn process(&mut self, pid: u32) -> io::Result<Option<cgroup::ProcInfo>> {
        cgroup::proc_info(pid)
    }

    fn stat(&mut self, pid: u32) -> io::Result<Option<(u32, u64)>> {
        cgroup::proc_stat(pid)
    }

    fn procs(&mut self, dir: &Opened, max: usize) -> io::Result<Vec<u32>> {
        cgroup::procs(dir, max)
    }

    fn stop_watching(&mut self) {
        self.watches = None;
        self.wds.clear();
    }

    fn unwatch(&mut self, wd: i32) -> bool {
        match (self.watches.as_mut(), self.wds.remove(&wd)) {
            // An error: already gone with its directory.
            (Some(w), Some(d)) => w.remove(d).is_ok(),
            _ => false,
        }
    }

    fn events(&mut self) -> io::Result<WatchStream> {
        use futures_util::StreamExt;
        use inotify::EventMask;
        let stream = inotify::Inotify::init().and_then(|i| i.into_event_stream([0u8; 4096]))?;
        self.watches = Some(stream.watches());
        self.wds.clear();
        Ok(Box::pin(stream.filter_map(|e| {
            let event = match e {
                Ok(e) if e.mask.contains(EventMask::Q_OVERFLOW) => Some(WatchEvent::Overflow),
                Ok(e) if e.mask.contains(EventMask::IGNORED) => {
                    Some(WatchEvent::Ignored(e.wd.get_watch_descriptor_id()))
                }
                Ok(e) if e.mask.contains(EventMask::MODIFY) => {
                    Some(WatchEvent::Modified(e.wd.get_watch_descriptor_id()))
                }
                // A name that is not UTF-8 is no tree directory and no
                // application (16 C3); a dynamic attachment's has one.
                Ok(e) if e.mask.contains(EventMask::ISDIR) => {
                    let wd = e.wd.get_watch_descriptor_id();
                    match e.name.and_then(|n| n.into_string().ok()) {
                        Some(name) if e.mask.contains(EventMask::CREATE) => Some(WatchEvent::Created { wd, name }),
                        Some(name) if e.mask.contains(EventMask::DELETE) => Some(WatchEvent::Deleted { wd, name }),
                        _ => None,
                    }
                }
                Ok(_) => None,
                Err(e) => Some(WatchEvent::Failed(e.to_string())),
            };
            std::future::ready(event)
        })))
    }
}

/// A command of the State to the task.
pub enum Command {
    /// A full reconciliation: the units read again, every attachment
    /// verified.
    Resync,
    /// The daemon stops with `on_shutdown = "cleanup"`: every pin removed,
    /// then the task ends.
    RemoveAll(oneshot::Sender<Result<(), String>>),
    /// A handshake whose unit is resolved and whose peer is in it: the
    /// conflicts, the attachment and the peer's revalidation (FR-GRP-2).
    Handshake(Box<handshake::Request>, oneshot::Sender<Outcome>),
    /// A handshake's answer, for the status, with the control group ID of
    /// the start it answered when resolved.
    Noted(String, Outcome, bool, Option<u64>),
    /// A launch or `attach NAME --pid` whose control group the request
    /// checked and opened (FR-GRP-3, design note 15 D3, D4).
    Launch(Box<super::request::Request>, oneshot::Sender<Outcome>),
}

/// The State's handle on the task.
#[derive(Clone)]
pub struct Handle {
    tx: mpsc::Sender<Command>,
    /// An applied reload's groups, with the sequence its confirmation
    /// carries (the startup's come with [`spawn`]): never lost, whatever
    /// the commands' queue holds; at most one per reload command.
    reloads: mpsc::UnboundedSender<(Setup, u64)>,
    link: watch::Receiver<Option<Link>>,
    view: watch::Receiver<View>,
}

impl Handle {
    pub async fn send(&self, c: Command) {
        let _ = self.tx.send(c).await;
    }

    pub fn try_send(&self, c: Command) {
        let _ = self.tx.try_send(c);
    }

    /// An applied reload's groups (FR-GRP-1), confirmed with `seq`.
    pub fn reload(&self, setup: Setup, seq: u64) {
        let _ = self.reloads.send((setup, seq));
    }

    /// Waits until the system manager is connected, at most `limit`
    /// (startup with terminal slices, FR-GRP-1); returns the link then.
    pub async fn connected_within(&self, limit: Duration) -> Option<Link> {
        let mut rx = self.link.clone();
        let _ = tokio::time::timeout(limit, rx.wait_for(|l| *l == Some(Link::Connected))).await;
        *rx.borrow()
    }

    /// The configuration's groups and the manager connection now.
    pub fn view(&self) -> View {
        self.view.borrow().clone()
    }

    /// The task's part of a handshake; `None` when the task ended.
    pub async fn handshake(&self, r: handshake::Request) -> Option<Outcome> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Handshake(Box::new(r), tx)).await.ok()?;
        rx.await.ok()
    }

    /// The task's part of a launch; `None` when the task ended.
    pub async fn launch(&self, r: super::request::Request) -> Option<Outcome> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Launch(Box::new(r), tx)).await.ok()?;
        rx.await.ok()
    }

    /// Records a handshake's answer (never waits: the status may miss one
    /// when the task's queue is full).
    pub fn noted(&self, name: &str, outcome: &Outcome, fail_closed: bool, incarnation: Option<u64>) {
        self.try_send(Command::Noted(
            name.to_owned(),
            outcome.clone(),
            fail_closed,
            incarnation,
        ));
    }

    pub async fn remove_all(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::RemoveAll(tx)).await;
        rx.await.map_err(|_| "the groups task ended".to_owned())?
    }
}

/// Starts the task on `handle` with the startup setup; the snapshots go to
/// `out` wrapped by `wrap`.
pub fn spawn<K: Kernel, T: Send + 'static>(
    handle: &tokio::runtime::Handle,
    kernel: K,
    setup: Setup,
    out: mpsc::Sender<T>,
    wrap: fn(Published) -> T,
) -> Handle {
    let (tx, rx) = mpsc::channel(16);
    let (reloads_tx, reloads_rx) = mpsc::unbounded_channel();
    let (link_tx, link_rx) = watch::channel(None);
    // The manager's snapshots, latest first: it never waits for the task
    // (which may be waiting for it).
    let (units_tx, units_rx) = watch::channel(None);
    let manager = setup.has_units().then(|| Manager::spawn(handle, units_tx.clone()));
    let (view_tx, view_rx) = watch::channel(View {
        setup: setup.clone(),
        manager: manager.clone(),
    });
    let task = Task::new(kernel, manager, units_tx, handle.clone(), link_tx, view_tx);
    handle.spawn(task.run(setup, rx, reloads_rx, units_rx, out, wrap));
    Handle {
        tx,
        reloads: reloads_tx,
        link: link_rx,
        view: view_rx,
    }
}

struct Task<K: Kernel> {
    kernel: Option<K>,
    manager: Option<Manager>,
    units_tx: watch::Sender<Option<Units>>,
    runtime: tokio::runtime::Handle,
    link_tx: watch::Sender<Option<Link>>,
    view_tx: watch::Sender<View>,
    setup: Setup,
    units: Option<Units>,
    /// Per `unit` name, its service's last handshake.
    answered: BTreeMap<String, Answered>,
    /// The registered services' effective handshakes, by name.
    effective: BTreeMap<String, effective::State>,
    /// The manager's reload count when they were last read.
    effective_read: Option<u64>,
    /// A check owed: at startup (a manager reload when one is not
    /// effective), or after a reload (its sequence, and whether its
    /// handshakes changed, which asks for a manager reload).
    owed: Option<Owed>,
    confirmed: Option<(u64, Vec<Failed>)>,
    attachments: BTreeMap<(Number, u64), Attachment>,
    /// Group pins inventoried and not judged yet (their group's resolution
    /// awaited), and pins whose link could not be read (C4).
    waiting: BTreeMap<PathBuf, (Name, Option<String>)>,
    foreign: Vec<String>,
    record: BTreeMap<(u8, u64), RecordEntry>,
    record_written: Option<Record>,
    record_error: Option<String>,
    conflicts: Vec<Conflict>,
    /// The launch, `--pid` and followed scopes left to a `unit` group that
    /// covers them (FR-GRP-1), by path; a covered application is its want.
    covered: BTreeMap<String, CoveredLaunch>,
    /// The dynamic attachments whose removal for a `unit` group's cover
    /// failed and is retried (FR-GRP-1): removed only while a unit's
    /// attachment still covers them; when the cover has ended they stay.
    yielding: BTreeSet<(Number, u64)>,
    /// PolyWAN's own control group, once read (decision 40 (c)).
    own: Option<String>,
    holds_own: Vec<HoldsOwn>,
    failures: BTreeMap<(Number, String), Failure>,
    reported: BTreeSet<(Number, String, String)>,
    new_failures: Vec<Failure>,
    /// Another pass is due at once (work a pass found after its turn).
    again: bool,
    /// Dynamic units whose former incarnation's attachment ended while
    /// they exist again at the same path: found again by the next pass
    /// (C4, F5).
    refound: Vec<(u32, String)>,
    failures_total: BTreeMap<String, u64>,
    backoff: Duration,
    retry: Option<Instant>,
    retest: Option<Instant>,
    retest_backoff: Duration,
    started: bool,
    last: Option<Snapshot>,
    /// The launch attachments to verify at the next pass (D6), or all.
    launch_dirty: BTreeSet<(Number, u64)>,
    launch_all: bool,
    watch: tree::Watching,
    apps: apps::Apps,
    follow: follow::Follow,
    /// The check of every launch attachment while one is unwatched or the
    /// watcher is not running (D6).
    sweep: Option<Instant>,
}

fn now() -> String {
    crate::events::rfc3339(std::time::SystemTime::now())
}

/// Each failure's identity: once per control group and cause.
/// `reported`'s place for an application's failures of user `uid` (never a
/// control group path, which starts with `/`).
const APP_MARKER: &str = "user ";

fn app_marker(uid: u32) -> String {
    format!("{APP_MARKER}{uid}")
}

fn cause(f: &Failure) -> String {
    match f.reason {
        AttachmentFailure::KernelError => format!("kernel_error:{}", f.errno.unwrap_or(0)),
        r => r.as_str().to_owned(),
    }
}

impl<K: Kernel> Task<K> {
    fn new(
        kernel: K,
        manager: Option<Manager>,
        units_tx: watch::Sender<Option<Units>>,
        runtime: tokio::runtime::Handle,
        link_tx: watch::Sender<Option<Link>>,
        view_tx: watch::Sender<View>,
    ) -> Task<K> {
        Task {
            kernel: Some(kernel),
            manager,
            units_tx,
            runtime,
            link_tx,
            view_tx,
            answered: BTreeMap::new(),
            effective: BTreeMap::new(),
            effective_read: None,
            owed: Some(Owed::Startup),
            confirmed: None,
            setup: Setup {
                mask: FwMask::DEFAULT,
                groups: Vec::new(),
                tested: None,
                bus_missing: false,
                expected: BTreeMap::new(),
            },
            units: None,
            attachments: BTreeMap::new(),
            waiting: BTreeMap::new(),
            foreign: Vec::new(),
            record: BTreeMap::new(),
            record_written: None,
            record_error: None,
            conflicts: Vec::new(),
            covered: BTreeMap::new(),
            yielding: BTreeSet::new(),
            own: None,
            holds_own: Vec::new(),
            failures: BTreeMap::new(),
            reported: BTreeSet::new(),
            new_failures: Vec::new(),
            again: false,
            refound: Vec::new(),
            failures_total: BTreeMap::new(),
            backoff: BACKOFF_MIN,
            retry: None,
            retest: None,
            retest_backoff: BACKOFF_MIN,
            started: false,
            last: None,
            launch_dirty: BTreeSet::new(),
            launch_all: false,
            watch: tree::Watching::default(),
            apps: apps::Apps::default(),
            follow: follow::Follow::default(),
            sweep: None,
        }
    }

    /// Runs `f` on the kernel in a blocking thread, awaited (C2).
    async fn k<R: Send + 'static>(&mut self, f: impl FnOnce(&mut K) -> R + Send + 'static) -> R {
        let mut kernel = self.kernel.take().expect("the kernel is back after each call");
        let (kernel, r) = tokio::task::spawn_blocking(move || {
            let r = f(&mut kernel);
            (kernel, r)
        })
        .await
        .expect("a kernel call never panics");
        self.kernel = Some(kernel);
        r
    }

    /// PolyWAN's own control group, read once; `None` while it cannot be
    /// read (decision 40 (c)).
    async fn own(&mut self) -> Option<String> {
        if self.own.is_none() {
            self.own = self.k(K::own_cgroup).await.filter(|o| cgroup::components(o).is_some());
        }
        self.own.clone()
    }

    async fn run<T: Send + 'static>(
        mut self,
        setup: Setup,
        mut commands: mpsc::Receiver<Command>,
        mut reloads: mpsc::UnboundedReceiver<(Setup, u64)>,
        mut units: watch::Receiver<Option<Units>>,
        out: mpsc::Sender<T>,
        wrap: fn(Published) -> T,
    ) {
        self.apply_setup(setup).await;
        let mut events: Option<WatchStream> = None;
        // A watcher event that concerns no attachment (another directory
        // of a busy parent such as `app.slice` removed) changes nothing:
        // no pass after it.
        let mut quiet = false;
        // Following's own timers (rechecks, the reconciliation) need only
        // the launch part of a pass, not the verification of every `unit`
        // attachment (item 14).
        let mut light = false;
        loop {
            if events.is_none() && !self.watcher_needed() {
                // Not needed any more: no retry pending, no limit shown (F2).
                self.watch.retry = None;
                self.watch.error = None;
            }
            if events.is_none() && self.watch.retry.is_none_or(|t| t <= Instant::now()) && self.watcher_needed() {
                match self.kernel.as_mut().map(K::events) {
                    Some(Ok(s)) => {
                        events = Some(s);
                        self.watch.started();
                    }
                    Some(Err(e)) => {
                        if self.watch.retry.is_none() {
                            tracing::warn!(
                                "the control group watcher cannot be created ({e}): it is tried again; meanwhile ended scopes are found by a check every minute and applications by a walk every 30 s"
                            );
                        }
                        self.watch.error = Some((e.raw_os_error(), e.to_string()));
                        self.watcher_lost();
                    }
                    None => {}
                }
            }
            if std::mem::take(&mut light) && !quiet && self.light_ok() {
                self.launch_pass().await;
                self.write_record().await;
                if let Some(p) = self.publish()
                    && out.send(wrap(p)).await.is_err()
                {
                    return;
                }
            } else if !std::mem::take(&mut quiet) {
                self.pass().await;
                self.check_effective().await;
                if let Some(p) = self.publish()
                    && out.send(wrap(p)).await.is_err()
                {
                    return;
                }
            }
            if std::mem::take(&mut self.again) {
                continue;
            }
            let far = Instant::now() + Duration::from_secs(3600);
            // Biased: a reload first, then the manager's latest snapshot,
            // then the commands, so that a handshake never acts on a view
            // older than what the manager already published.
            tokio::select! {
                biased;
                r = reloads.recv() => if let Some((s, seq)) = r {
                    let (old, new) = (&self.setup.expected, &s.expected);
                    let services = new
                        .iter()
                        .filter(|(n, e)| old.get(*n) != Some(*e))
                        .map(|(n, _)| n.clone())
                        .collect();
                    let changed = old != new;
                    self.apply_setup(s).await;
                    self.owed = Some(Owed::Reload { seq, changed, services });
                },
                r = units.changed() => if r.is_ok() {
                    let u = units.borrow_and_update().clone();
                    if let Some(u) = u {
                        self.link_tx.send_replace(Some(u.link));
                        self.units = Some(u);
                    }
                },
                c = commands.recv() => match c {
                    Some(Command::Resync) => {
                        if let Some(m) = &self.manager {
                            m.resync();
                        }
                        self.launch_all = true;
                    }
                    Some(Command::RemoveAll(tx)) => {
                        // The daemon stops: nothing is attached after it.
                        let r = self.remove_all().await;
                        let _ = tx.send(r);
                        return;
                    }
                    Some(Command::Handshake(r, tx)) => {
                        let o = self.handshake(*r).await;
                        let _ = tx.send(o);
                    }
                    Some(Command::Noted(name, outcome, fail_closed, incarnation)) => {
                        if self.setup.groups.iter().any(|g| g.unit() == Some(name.as_str())) {
                            self.answered.insert(name, Answered::new(outcome, fail_closed, incarnation));
                        }
                    }
                    Some(Command::Launch(r, tx)) => {
                        let o = self.launch(*r).await;
                        let _ = tx.send(o);
                    }
                    None => return,
                },
                e = launch::next_event(&mut events), if events.is_some() => {
                    // What the event added: a pass that returned early may
                    // have left keys pending, which a quiet event leaves for
                    // the next pass that runs.
                    let before = self.pending_work();
                    if self.on_watch_event(e) {
                        quiet = self.pending_work() == before;
                    } else {
                        events = None;
                        self.k(K::stop_watching).await;
                    }
                }
                () = tokio::time::sleep_until(self.sweep.unwrap_or(far)), if self.sweep.is_some() => {
                    self.sweep = None;
                    self.watch.unwatched.clear();
                    self.launch_all = true;
                }
                () = tokio::time::sleep_until(self.watch.retry.unwrap_or(far)), if events.is_none() && self.watch.retry.is_some() => {}
                () = tokio::time::sleep_until(self.watch.walk_at.unwrap_or(far)), if self.watch.walk_at.is_some() => {
                    self.watch.walk_at = None;
                    self.watch.walk = true;
                }
                () = tokio::time::sleep_until(self.follow.next_at().unwrap_or(far)), if self.follow.next_at().is_some() => {
                    self.follow.fire();
                    light = true;
                }
                () = tokio::time::sleep_until(self.retry.unwrap_or(far)), if self.retry.is_some() => {
                    self.retry = None;
                }
                () = tokio::time::sleep_until(self.retest.unwrap_or(far)), if self.retest.is_some() => {
                    self.retest = None;
                    self.test_again().await;
                }
            }
        }
    }

    async fn apply_setup(&mut self, setup: Setup) {
        if setup.has_units() && self.manager.is_none() {
            self.manager = Some(Manager::spawn(&self.runtime, self.units_tx.clone()));
        }
        let watched: BTreeSet<String> = if setup.bus_missing {
            BTreeSet::new()
        } else {
            setup
                .groups
                .iter()
                .filter_map(|g| g.unit().map(str::to_owned))
                .collect()
        };
        if let Some(m) = &self.manager {
            m.watch(watched).await;
        }
        if !setup.has_units() {
            self.link_tx.send_replace(None);
        }
        self.retest = matches!(
            setup.tested,
            Some(Tested {
                availability: Availability::Transient { .. },
                ..
            })
        )
        .then(|| Instant::now() + self.retest_backoff);
        // A new configuration retries its failures at once; a removed
        // group's reported failures are forgotten (by number, which another
        // group may take).
        self.failures.clear();
        self.reported
            .retain(|(n, _, _)| setup.groups.iter().any(|g| g.number == *n));
        self.retry = None;
        self.backoff = BACKOFF_MIN;
        self.answered
            .retain(|n, _| setup.groups.iter().any(|g| g.unit() == Some(n.as_str())));
        self.setup = setup;
        self.publish_view();
    }

    fn publish_view(&self) {
        self.view_tx.send_replace(View {
            setup: self.setup.clone(),
            manager: self.manager.clone(),
        });
    }

    async fn test_again(&mut self) {
        let Some(first) = self.setup.groups.first() else {
            return;
        };
        let program = Some((self.setup.mask, first.value()));
        let availability = Availability::of(&avail::run(program).await);
        if let Availability::Transient { .. } = availability {
            self.retest_backoff = (self.retest_backoff * 2).min(BACKOFF_MAX);
            self.retest = Some(Instant::now() + self.retest_backoff);
        } else {
            self.retest_backoff = BACKOFF_MIN;
        }
        self.setup.tested = Some(Tested {
            availability,
            invocation: Invocation::Retry,
            at: now(),
        });
        self.publish_view();
    }

    fn group(&self, n: Number) -> Option<&GroupSpec> {
        self.setup.groups.iter().find(|g| g.number == n)
    }

    fn connected(&self) -> bool {
        self.units.as_ref().is_some_and(|u| u.link == Link::Connected)
    }

    /// The group's resolution while connected: `Some(Ok(Some(path)))` a
    /// control group to attach, `Some(Ok(None))` none now, `Some(Err)` the
    /// call failed; `None` when not known (not connected).
    fn resolution(&self, g: &GroupSpec) -> Option<Result<Option<String>, String>> {
        let unit = g.unit()?;
        let units = self.units.as_ref().filter(|u| u.link == Link::Connected)?;
        Some(match units.units.get(unit)? {
            Ok(u) => Ok(u.control_group.clone()),
            Err(e) => Err(e.clone()),
        })
    }

    /// The control group to attach of [`Self::resolution`], if any.
    fn resolved(&self, g: &GroupSpec) -> Option<String> {
        self.resolution(g)?.ok()?
    }

    fn unit_of(&self, g: &GroupSpec) -> Option<&Unit> {
        let units = self.units.as_ref().filter(|u| u.link == Link::Connected)?;
        units.units.get(g.unit()?)?.as_ref().ok()
    }

    /// What the usable `unit` groups cover now (FR-GRP-1's precedence):
    /// the control groups their own attachments are on, each with its
    /// group. Only an attachment this task holds counts, a link attached
    /// and verified by a pass: never a unit's resolved or expected control
    /// group, a pin still waiting to be judged, or an attachment that
    /// failed, since until the unit's own program runs there it must take
    /// nothing away. Never a control group that holds PolyWAN, nor any
    /// while PolyWAN's own cannot be read (decision 40 (c): never
    /// attached).
    pub(super) fn unit_covers(&self) -> Vec<(GroupKey, String)> {
        self.attachments
            .values()
            .filter(|a| !a.dynamic() && self.group(a.group).is_some_and(|g| self.setup.usable(g)))
            .filter(|a| !holds_own(self.own.as_deref(), &a.cgroup))
            .map(|a| (a.key.clone(), a.cgroup.clone()))
            .collect()
    }

    /// The usable `unit` group whose attachment covers the control group
    /// at `path` (on it, or on one above it), with the attachment's control
    /// group ([`Self::unit_covers`]). Only this removes an `application` or
    /// launcher group's attachment or pin, refuses a launch with
    /// `covered_by_unit`, or shows a control group as covered.
    pub(super) fn covering(&self, path: &str) -> Option<(GroupKey, String)> {
        self.unit_covers()
            .into_iter()
            .find(|(_, p)| cgroup::at_or_below(path, p))
    }

    /// Whether the attachment `a` yields to a `unit` group's attachment on
    /// the control group at `unit` (FR-GRP-1's precedence): an
    /// `application` or launcher group's, on that control group or below
    /// it. It is no obstacle to the unit's attachment, and is removed once
    /// that one exists. Any other nesting attachment is a conflict (another
    /// `unit` group's, or a dynamic one around the unit's control group,
    /// whose program would run last there).
    fn yields(a: &Attachment, unit: &str) -> bool {
        a.dynamic() && cgroup::at_or_below(&a.cgroup, unit)
    }

    /// The covered scopes whose cover ended (the `unit` group removed,
    /// unusable, detached or attached elsewhere) or whose group did are
    /// forgotten; they are not attached again (FR-GRP-1).
    pub(super) fn prune_covered(&mut self) {
        if self.covered.is_empty() {
            return;
        }
        let covers = self.unit_covers();
        let mut covered = std::mem::take(&mut self.covered);
        covered.retain(|path, c| {
            let by = covers.iter().find(|(_, p)| cgroup::at_or_below(path, p));
            let group = self.group(c.group).is_some_and(|g| g.dynamic() && self.setup.usable(g));
            match by {
                Some((by, _)) if group => {
                    c.by = by.clone();
                    true
                }
                _ => false,
            }
        });
        self.covered = covered;
    }

    /// Removes the dynamic attachment `key`, which the `unit` group `by`
    /// covers, and only then records its control group as covered: an
    /// application's unit stays wanted (attached again in place when the
    /// cover ends), a launch's scope is shown for this run and never
    /// attached again. `false` when its pin could not be removed: it stays
    /// attached, both programs running and the unit's last, and its removal
    /// is tried again like a launch's (`remove_launch`), for as long as a
    /// unit's attachment covers it (`yielding`).
    pub(super) async fn remove_covered(&mut self, key: (Number, u64), by: &GroupKey) -> bool {
        let Some(a) = self.attachments.get(&key).cloned() else {
            return false;
        };
        self.remove_launch(key).await;
        if self.attachments.contains_key(&key) {
            self.yielding.insert(key);
            return false;
        }
        match &a.key {
            GroupKey::Application(_) => self.cover_want(&a.cgroup, a.group, by),
            _ => {
                // No launch is left to follow.
                self.follow.launches.remove(&key);
                self.follow.unadmitted.remove(&key);
                self.covered.insert(
                    a.cgroup.clone(),
                    CoveredLaunch {
                        group: a.group,
                        cgroup_id: a.cgroup_id,
                        by: by.clone(),
                    },
                );
            }
        }
        true
    }

    /// FR-GRP-1's precedence, once a usable `unit` group's attachment
    /// exists (made by a pass or a handshake, or adopted): the attachments
    /// of `application` and launcher groups on its control group or below
    /// it are removed. Until then both programs run, the descendant's first
    /// and the ancestor's last, so new sockets already carry the unit's
    /// value; before the unit's attachment exists nothing is removed.
    async fn unit_precedence(&mut self) {
        let covers = self.unit_covers();
        if covers.is_empty() {
            return;
        }
        // One whose removal failed is tried again by the launch part.
        let below: Vec<((Number, u64), GroupKey, GroupKey)> = self
            .attachments
            .iter()
            .filter(|(k, a)| a.dynamic() && !self.watch.removing.contains(k))
            .filter_map(|(k, a)| {
                let (by, _) = covers.iter().find(|(_, p)| cgroup::at_or_below(&a.cgroup, p))?;
                Some((*k, a.key.clone(), by.clone()))
            })
            .collect();
        let mut removed: BTreeMap<GroupKey, (usize, BTreeSet<String>)> = BTreeMap::new();
        for (key, group, by) in below {
            if self.remove_covered(key, &by).await {
                let (n, groups) = removed.entry(by).or_default();
                *n += 1;
                groups.insert(match &group {
                    GroupKey::Application(id) => format!("application {id}"),
                    k => format!("launcher {}", k.launcher().unwrap_or_default()),
                });
            }
        }
        if !self.covered.is_empty() || !self.watch.removing.is_empty() {
            self.arm_sweep();
        }
        for (by, (n, groups)) in removed {
            let unit = match &by {
                GroupKey::Unit(u) => u.as_str(),
                _ => continue,
            };
            tracing::info!(
                "{unit} is attached: removed {n} attachment{} inside it ({}); its policy applies there",
                if n == 1 { "" } else { "s" },
                groups.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
    }

    /// The start's inventory (once, before any adoption or removal).
    async fn start(&mut self) {
        let (inv, record) = self
            .k(|k| {
                let inv = k.inventory();
                if let Ok(i) = &inv {
                    k.remove_abandoned_tests(i);
                }
                (inv, k.read_record())
            })
            .await;
        match inv {
            Ok(inv) => {
                self.foreign = inv.foreign.clone();
                for (name, path) in inv.pins {
                    if let Name::Group { .. } = name {
                        self.waiting.insert(path, (name, None));
                    }
                }
                self.started = true;
            }
            Err(e) => {
                // An unreadable directory: retried; nothing is attached
                // before the inventory, so that no pin is duplicated.
                let error = format!("{}: {e}", pins::dir().display());
                if self.record_error.as_ref() != Some(&error) {
                    tracing::warn!(
                        "the group pins cannot be listed ({error}): nothing is attached until they can, tried again"
                    );
                }
                self.record_error = Some(error);
                self.schedule_retry();
                return;
            }
        }
        for e in record.unwrap_or_default().attachments {
            self.record.insert((e.number, e.cgroup_id), e);
        }
    }

    fn schedule_retry(&mut self) {
        if self.retry.is_none() {
            self.retry = Some(Instant::now() + self.backoff);
            self.backoff = (self.backoff * 2).min(BACKOFF_MAX);
        }
    }

    async fn unlink(&mut self, pin: PathBuf) -> bool {
        let p = pin.clone();
        match self.k(move |k| k.remove(&p)).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!("removing {}: {e}", pin.display());
                false
            }
        }
    }

    /// Whether a pass would reach its launch part with nothing else to
    /// do first: started, the groups available and one of them usable.
    fn light_ok(&self) -> bool {
        self.started && self.setup.available() && self.setup.groups.iter().any(|g| self.setup.usable(g))
    }

    async fn pass(&mut self) {
        if self.setup.groups.is_empty() && self.attachments.is_empty() && self.waiting.is_empty() && self.started {
            // The tree's watches released.
            self.tree_pass().await;
            return;
        }
        let missing = matches!(
            self.setup.tested,
            Some(Tested {
                availability: Availability::Unavailable { .. },
                ..
            })
        );
        let transient = !missing && !self.setup.available() && self.setup.tested.is_some();
        if transient {
            // Kept as they are; the test is run again.
            return;
        }
        if !self.started {
            self.start().await;
            if !self.started {
                return;
            }
        }
        // Pins of groups no configured group needs, and of unusable groups
        // (a missing feature, the bus's socket absent): removed by
        // unlinking alone (F1), without inspection.
        let unusable = |t: &Self, n: Number| t.group(n).is_none_or(|g| missing || !t.setup.usable(g));
        let drop_waiting: Vec<PathBuf> = self
            .waiting
            .iter()
            .filter(|(_, (name, _))| matches!(name, Name::Group { group, .. } if unusable(self, *group)))
            .map(|(p, _)| p.clone())
            .collect();
        for p in drop_waiting {
            if self.unlink(p.clone()).await {
                self.waiting.remove(&p);
            }
        }
        let drop_attached: Vec<(Number, u64)> = self
            .attachments
            .iter()
            .filter(|(_, a)| unusable(self, a.group))
            .map(|(k, _)| *k)
            .collect();
        for key in drop_attached {
            self.detach(key).await;
        }
        if missing || self.setup.groups.iter().all(|g| !self.setup.usable(g)) {
            self.tree_pass().await;
            self.conflicts.clear();
            self.holds_own.clear();
            self.covered.clear();
            self.write_record().await;
            return;
        }
        // The launch work never waits for the system manager (C11).
        self.launch_pass().await;
        if !self.connected() {
            // The attachments made stay; nothing is judged without a
            // resolution (FR-GRP-1).
            self.write_record().await;
            if self.waiting.keys().any(|p| self.launch_pin(p)) {
                self.schedule_retry();
            } else if self.failures.is_empty() && self.retry.is_none() {
                // Nothing failing (a configuration without `unit` groups
                // never connects): the next failure retried soon (F11).
                self.backoff = BACKOFF_MIN;
            }
            return;
        }
        // A service seen running since its handshake stopped it is no
        // longer kept from starting.
        let units = self.units.as_ref().map(|u| &u.units);
        self.answered.retain(|n, a| {
            if a.outcome.starts(a.fail_closed) {
                return true;
            }
            match units.and_then(|u| u.get(n)) {
                Some(Ok(unit)) if unit.control_group.is_none() => {
                    a.gone = true;
                    true
                }
                Some(Ok(unit)) => !a.ran_since(unit),
                _ => true,
            }
        });
        self.own().await;
        self.judge_waiting().await;
        self.verify().await;
        self.attach_needed().await;
        self.write_record().await;
        if !self.failures.is_empty() || !self.waiting.is_empty() {
            self.schedule_retry();
        } else {
            self.backoff = BACKOFF_MIN;
        }
    }

    /// The expectation for group `n` now: its control group opened, and
    /// the tag of its program. `Ok(None)`: the group needs no control
    /// group now; `Err`: not known yet.
    async fn expected(&mut self, n: Number) -> Result<Option<(Opened, u64)>, String> {
        let Some(g) = self.group(n).cloned() else {
            return Ok(None);
        };
        let path = match self.resolution(&g) {
            None => return Err("the system manager has not resolved the unit".into()),
            Some(Err(e)) => return Err(e),
            Some(Ok(None)) => return Ok(None),
            Some(Ok(Some(p))) => p,
        };
        let value = g.value();
        let (opened, tag) = self.k(move |k| (k.open(&path), k.tag(value))).await;
        let tag = tag.map_err(|e| format!("PolyWAN's program cannot be loaded: {e}"))?;
        match opened {
            Ok(o) => Ok(Some((o, tag))),
            Err(OpenError::Gone | OpenError::BadPath) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// D4 with C4's three outcomes, for the pins waiting.
    async fn judge_waiting(&mut self) {
        let waiting: Vec<(PathBuf, Name)> = self
            .waiting
            .iter()
            .filter(|(p, _)| !self.launch_pin(p))
            .map(|(p, (n, _))| (p.clone(), *n))
            .collect();
        for (path, name) in waiting {
            let Name::Group { group, cgroup_id } = name else {
                continue;
            };
            // Never adopted on a control group that holds PolyWAN (decision
            // 40 (c)), whatever else is known; kept while PolyWAN's own
            // cannot be read.
            let resolved = self.group(group).and_then(|g| self.resolved(g));
            match (self.own.as_deref(), resolved) {
                (None, _) => {
                    let why = "PolyWAN cannot read its own control group (see the daemon's log)".to_owned();
                    self.keep_waiting(&path, why);
                    continue;
                }
                (Some(own), Some(p)) if cgroup::at_or_below(own, &p) => {
                    let why = format!("its control group {p} holds PolyWAN itself");
                    self.drop_waiting(path, &why).await;
                    continue;
                }
                _ => {}
            }
            let expected = match self.expected(group).await {
                Ok(e) => e,
                Err(e) => {
                    self.waiting.insert(path, (name, Some(e)));
                    continue;
                }
            };
            let Some((opened, tag)) = expected else {
                if self.unlink(path.clone()).await {
                    self.waiting.remove(&path);
                }
                continue;
            };
            let p = path.clone();
            // The directory stays open through the inspection (C5).
            let (inspection, opened) = self.k(move |k| (k.inspect(&p), opened)).await;
            let verdict = match inspection {
                Inspection::Gone => {
                    self.waiting.remove(&path);
                    continue;
                }
                Inspection::Unknown(e) => {
                    self.waiting.insert(path, (name, Some(e)));
                    continue;
                }
                Inspection::Facts(f) => pins::judge(
                    &name,
                    &f,
                    &Expected {
                        inode: opened.inode,
                        tag,
                    },
                ),
            };
            // Another group's nesting attachment stays, except an
            // `application` or launcher group's on this control group or
            // below it, which yields to this one once it is adopted
            // (FR-GRP-1's precedence).
            let taken = self
                .attachments
                .values()
                .any(|a| a.group != group && cgroup::nested(&a.cgroup, &opened.path) && !Self::yields(a, &opened.path));
            match verdict {
                Verdict::Adopt if !taken && !self.attachments.contains_key(&(group, cgroup_id)) => {
                    let g = self.group(group).cloned().expect("expected() found it");
                    let recorded = self.record.get(&(group.get(), cgroup_id)).cloned();
                    self.attachments.insert(
                        (group, cgroup_id),
                        Attachment {
                            group,
                            key: g.key.clone(),
                            cgroup: opened.path.clone(),
                            cgroup_id,
                            pin: path.clone(),
                            in_place: recorded.as_ref().is_some_and(|r| r.in_place),
                            coverage_unknown: recorded.as_ref().is_none_or(|r| r.coverage_unknown),
                            since: recorded.map_or_else(now, |r| r.since),
                            origin: None,
                        },
                    );
                    self.waiting.remove(&path);
                }
                Verdict::Adopt if self.attachments.get(&(group, cgroup_id)).is_some_and(|a| a.pin == path) => {
                    // Already this task's own attachment.
                    self.waiting.remove(&path);
                }
                Verdict::Adopt | Verdict::Remove(_) => {
                    if let Verdict::Remove(why) = verdict {
                        tracing::info!("removing the group pin {}: {why}", path.display());
                    }
                    if self.unlink(path.clone()).await {
                        self.waiting.remove(&path);
                    }
                }
            }
        }
    }

    async fn detach(&mut self, key: (Number, u64)) {
        let Some(a) = self.attachments.get(&key) else {
            return;
        };
        let pin = a.pin.clone();
        if self.unlink(pin).await {
            self.forget_attachment(key).await;
        }
    }

    /// Forgets an attachment whose link is gone, with its watch (D6).
    async fn forget_attachment(&mut self, key: (Number, u64)) {
        self.attachments.remove(&key);
        self.forget_watch(key).await;
    }

    /// The attachments kept: still needed by their group, still on the
    /// control group resolved now (by identity, within one inspection).
    async fn verify(&mut self) {
        // Launch attachments are verified by the watcher's events, full
        // reconciliations and the start (D7 a).
        let keys: Vec<(Number, u64)> = self
            .attachments
            .iter()
            .filter(|(_, a)| !a.dynamic())
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            let a = self.attachments[&key].clone();
            if holds_own(self.own.as_deref(), &a.cgroup) {
                // One that holds PolyWAN is detached (decision 40 (c)).
                self.detach(key).await;
                continue;
            }
            let expected = match self.expected(a.group).await {
                Ok(e) => e,
                // Not known: kept as it is.
                Err(_) => continue,
            };
            let keep = match expected {
                Some((opened, _)) if opened.path == a.cgroup => {
                    let pin = a.pin.clone();
                    let (inspection, opened) = self.k(move |k| (k.inspect(&pin), opened)).await;
                    match inspection {
                        Inspection::Facts(f) => f.cgroup_id.is_some_and(|id| cgroup::designates(opened.inode, id)),
                        Inspection::Gone => {
                            // Removed by someone else: made again.
                            self.forget_attachment(key).await;
                            continue;
                        }
                        Inspection::Unknown(_) => true,
                    }
                }
                _ => false,
            };
            if !keep {
                self.detach(key).await;
            }
        }
    }

    /// The attachments the groups need and do not have.
    async fn attach_needed(&mut self) {
        self.conflicts.clear();
        self.holds_own.clear();
        let usable: Vec<GroupSpec> = self
            .setup
            .groups
            .iter()
            .filter(|g| self.setup.usable(g))
            .cloned()
            .collect();
        for g in &usable {
            let resolved = self.resolved(g);
            // Never a control group that holds PolyWAN (decision 40 (c)):
            // shown, not retried, also while the removal of an attachment
            // or a pin on it has not succeeded yet.
            if let (Some(own), Some(path)) = (self.own.clone(), &resolved)
                && cgroup::at_or_below(&own, path)
            {
                // A failure while PolyWAN's own was unknown ends.
                self.failures.remove(&(g.number, path.clone()));
                self.holds_own.push(HoldsOwn {
                    group: g.key.clone(),
                    cgroup: path.clone(),
                    own,
                });
                continue;
            }
            if self.attachments.values().any(|a| a.group == g.number) {
                continue;
            }
            if self
                .waiting
                .values()
                .any(|(n, _)| matches!(n, Name::Group { group, .. } if *group == g.number))
            {
                // Its pin is judged first (a blind second attachment
                // duplicates the program, S7a).
                continue;
            }
            let Some(path) = resolved else {
                continue;
            };
            // While PolyWAN's own control group cannot be read, nothing is
            // attached: a failure, retried.
            if self.own.is_none() {
                self.fail(
                    g,
                    &path,
                    AttachmentFailure::KernelError,
                    None,
                    "PolyWAN cannot read its own control group (/proc/self/cgroup), so it attaches no slice or service until it can".into(),
                );
                continue;
            }
            // Another group's nesting attachment stays, a conflict; an
            // `application` or launcher group's on this control group or
            // below it is no obstacle: this group is attached first, then
            // that one removed (FR-GRP-1's precedence,
            // [`Self::unit_precedence`]).
            if let Some(other) = self
                .attachments
                .values()
                .find(|a| a.group != g.number && cgroup::nested(&a.cgroup, &path) && !Self::yields(a, &path))
            {
                self.conflicts.push(Conflict {
                    group: g.key.clone(),
                    cgroup: path.clone(),
                    with: other.key.clone(),
                    with_cgroup: other.cgroup.clone(),
                });
                self.fail(
                    g,
                    &path,
                    AttachmentFailure::GroupConflict,
                    None,
                    "nested with another group's control group".into(),
                );
                continue;
            }
            if self.over_capacity(g, &path).is_some() {
                continue;
            }
            if self.failures.contains_key(&(g.number, path.clone())) && self.retry.is_some() {
                // Waiting for its retry.
                continue;
            }
            let in_place = g.is_service()
                && self
                    .unit_of(g)
                    .is_some_and(|u| u.active_state != "inactive" && u.active_state != "failed");
            let _ = self.attach_at(g, &path, in_place).await;
        }
        self.unit_precedence().await;
        self.settle_covers();
        // Failures of control groups no longer wanted end.
        let groups = &self.setup.groups;
        let wanted: BTreeSet<(Number, String)> = groups
            .iter()
            .filter_map(|g| Some((g.number, self.resolved(g)?)))
            .collect();
        // Dynamic groups' failures are their own (launches, applications).
        let dynamic: BTreeSet<Number> = groups.iter().filter(|g| g.dynamic()).map(|g| g.number).collect();
        self.failures
            .retain(|k, _| wanted.contains(k) || dynamic.contains(&k.0));
        let conflicted: BTreeSet<(Number, String)> = self
            .conflicts
            .iter()
            .filter_map(|c| {
                groups
                    .iter()
                    .find(|g| g.key == c.group)
                    .map(|g| (g.number, c.cgroup.clone()))
            })
            .collect();
        self.failures.retain(|k, f| {
            f.reason != AttachmentFailure::GroupConflict || conflicted.contains(k) || dynamic.contains(&k.0)
        });
    }

    /// The capacity rule (FR-GRP-1): `None` while another attachment fits;
    /// otherwise the failure, recorded for `g`'s control group `cgroup`.
    fn over_capacity(&mut self, g: &GroupSpec, cgroup: &str) -> Option<String> {
        if self.attachments.len() < CAPACITY {
            return None;
        }
        let detail = format!("at most {CAPACITY} control groups are attached at once");
        self.fail(g, cgroup, AttachmentFailure::Capacity, None, detail.clone());
        Some(detail)
    }

    /// Attaches `g`'s program to the control group at `path`, pinned and
    /// recorded (`in_place` when its processes ran before); a kernel
    /// failure is recorded and its text returned.
    async fn attach_at(&mut self, g: &GroupSpec, path: &str, in_place: bool) -> Result<(Number, u64), String> {
        let r = self.try_attach_at(g, path, in_place).await;
        if let Err((errno, detail)) = &r {
            self.fail(g, path, AttachmentFailure::KernelError, *errno, detail.clone());
        }
        r.map_err(|e| e.1)
    }

    /// [`Self::attach_at`] without recording a failure (following reports
    /// its own, item 18): the attachment's key, or the errno and text.
    pub(super) async fn try_attach_at(
        &mut self,
        g: &GroupSpec,
        path: &str,
        in_place: bool,
    ) -> Result<(Number, u64), (Option<i32>, String)> {
        let (value, number, p) = (g.value(), g.number, path.to_owned());
        let r = self
            .k(move |k| match k.open(&p) {
                Ok(o) => k.attach(number, value, &o).map(|(pin, id)| (pin, id, o.path)),
                Err(e) => Err(AttachError {
                    errno: match &e {
                        OpenError::Io(e) => e.raw_os_error(),
                        _ => None,
                    },
                    detail: e.to_string(),
                }),
            })
            .await;
        match r {
            Ok((pin, cgroup_id, cg)) => {
                self.failures.remove(&(g.number, path.to_owned()));
                self.attachments.insert(
                    (g.number, cgroup_id),
                    Attachment {
                        group: g.number,
                        key: g.key.clone(),
                        cgroup: cg,
                        cgroup_id,
                        pin,
                        in_place,
                        coverage_unknown: false,
                        since: now(),
                        origin: None,
                    },
                );
                Ok((g.number, cgroup_id))
            }
            Err(e) => Err((e.errno, e.detail)),
        }
    }

    /// A handshake's attachment (FR-GRP-2, D8): the unit resolved for this
    /// request and its peer found in its control group by the caller.
    /// Never `attached` for a service that more than one group names or
    /// whose control group nests with another group's; an attachment of
    /// the group on that control group is reused only when it is proven to
    /// be on its live incarnation; the deadline is enforced before the
    /// attach step (C2); the peer is revalidated (PID, start time, still in
    /// the control group or below it) before the acknowledgement.
    async fn handshake(&mut self, r: handshake::Request) -> Outcome {
        let Some(g) = self
            .setup
            .groups
            .iter()
            .find(|g| g.unit() == Some(r.name.as_str()))
            .cloned()
        else {
            return Outcome::Refused(
                crate::doc::ErrorCode::NotRegistered,
                format!(
                    "no policy of the running configuration writes unit = \"{}\" any more",
                    r.name
                ),
            );
        };
        if !self.setup.usable(&g) {
            return handshake::unavailable(&g, &self.setup.unavailable_text(), handshake::SERVICE_MAY_NOT_START);
        }
        if !self.started {
            // The pins are inventoried before any attachment (a blind
            // second attachment duplicates the program, S7a).
            self.start().await;
            if !self.started {
                return Outcome::Refused(
                    crate::doc::ErrorCode::AttachmentFailed,
                    format!(
                        "PolyWAN cannot read its pins directory {} yet (see the daemon's log); start the service again",
                        pins::dir().display()
                    ),
                );
            }
        }
        // FR-GRP-1: another configured name designating the same service.
        let same = |name: &str| {
            r.unit.names.iter().any(|n| n == name)
                || r.unit.id == name
                || self
                    .units
                    .as_ref()
                    .and_then(|u| u.units.get(name))
                    .is_some_and(|u| u.as_ref().is_ok_and(|u| u.id == r.unit.id))
        };
        let others: Vec<&GroupSpec> = self
            .setup
            .groups
            .iter()
            .filter(|o| o.number != g.number && o.unit().is_some_and(same))
            .collect();
        if !others.is_empty() {
            return handshake::conflict(&g, &others);
        }
        // The manager published the request's resolution before answering
        // it, and the task took that snapshot (or a newer one) before this
        // command: a name that now designates another unit (an alias
        // re-pointed meanwhile) is not attached for the former one.
        let now_designates = self
            .units
            .as_ref()
            .filter(|u| u.link == Link::Connected)
            .and_then(|u| u.units.get(&r.name))
            .and_then(|u| u.as_ref().ok())
            .map(|u| u.id.clone());
        if now_designates.is_some_and(|id| id != r.unit.id) {
            return Outcome::Refused(
                crate::doc::ErrorCode::TargetChanged,
                format!(
                    "{} designates another unit since the request was resolved; start the service again",
                    r.name
                ),
            );
        }
        // Never a control group that holds PolyWAN (decision 40 (c)).
        let own = self.own().await;
        if holds_own(own.as_deref(), &r.cgroup) {
            return match own {
                Some(own) => Outcome::Refused(
                    crate::doc::ErrorCode::InvalidScope,
                    format!(
                        "remove unit = \"{}\" from the configuration: its control group {} holds PolyWAN itself ({own}), which PolyWAN never attaches",
                        r.name, r.cgroup
                    ),
                ),
                None => Outcome::Refused(
                    crate::doc::ErrorCode::AttachmentFailed,
                    "PolyWAN cannot read its own control group (see the daemon's log), so it attaches no service now; start the service again".into(),
                ),
            };
        }
        let waits = |t: &Self| {
            t.waiting
                .values()
                .any(|(n, _)| matches!(n, Name::Group { group, .. } if *group == g.number))
        };
        if waits(self) {
            // A pin of the group found at start is judged first (adopted
            // or removed), never doubled.
            self.judge_waiting().await;
            if waits(self) {
                return Outcome::Refused(
                    crate::doc::ErrorCode::AttachmentFailed,
                    "an attachment PolyWAN found at its start cannot be inspected yet (see polywan status); start the service again".into(),
                );
            }
        }
        // An `application` or launcher group's attachment on the service's
        // control group or below it yields to the service's (FR-GRP-1's
        // precedence), removed once this one is made.
        if let Some(other) = self
            .attachments
            .values()
            .find(|a| a.group != g.number && cgroup::nested(&a.cgroup, &r.cgroup) && !Self::yields(a, &r.cgroup))
        {
            let other = self.group(other.group).cloned();
            return match other {
                Some(o) => handshake::conflict(&g, &[&o]),
                None => Outcome::Refused(
                    crate::doc::ErrorCode::GroupConflict,
                    "the service's control group nests with an attachment being removed; start the service again"
                        .into(),
                ),
            };
        }
        let existing = self
            .attachments
            .iter()
            .find(|(_, a)| a.group == g.number && a.cgroup == r.cgroup)
            .map(|(k, a)| (*k, a.pin.clone()));
        let mut reused = None;
        if let Some((key, pin)) = existing {
            let path = r.cgroup.clone();
            // A path gone (or no longer a plain path) or a pin gone proves the
            // link stale; an I/O error, or a link that cannot be inspected
            // now, proves nothing.
            let live = self.k(move |k| launch::scope(k, &path, &pin)).await;
            if live == launch::Scope::Unknown {
                // Kept, as the reconciliation keeps it: the requester may be
                // a process of a running service, whose sockets an unlink
                // would leave unmarked.
                return Outcome::Refused(
                    crate::doc::ErrorCode::AttachmentFailed,
                    "the service's attachment cannot be inspected now (see polywan status); start the service again"
                        .into(),
                );
            }
            if live == launch::Scope::Holds {
                reused = Some(key);
            } else {
                // A former incarnation's link, or one that cannot be read:
                // removed first, never doubled.
                self.detach(key).await;
                if self.attachments.contains_key(&key) {
                    return Outcome::Refused(
                        crate::doc::ErrorCode::AttachmentFailed,
                        "an earlier attachment of the service's control group could not be removed (see the daemon's log); start the service again".into(),
                    );
                }
            }
        }
        if reused.is_none() {
            if let Some(detail) = self.over_capacity(&g, &r.cgroup) {
                return Outcome::Refused(crate::doc::ErrorCode::AttachmentFailed, detail);
            }
            if Instant::now() >= r.attach_by {
                return Outcome::Refused(
                    crate::doc::ErrorCode::AttachmentFailed,
                    "no time was left for the attachment within the request's deadline; start the service again".into(),
                );
            }
            if let Err(detail) = self.attach_at(&g, &r.cgroup, false).await {
                return Outcome::Refused(crate::doc::ErrorCode::AttachmentFailed, detail);
            }
        }
        self.unit_precedence().await;
        self.write_record().await;
        let (peer, cg) = (r.peer, r.cgroup.clone());
        let still = self
            .k(move |_| peer.cgroup().is_some_and(|p| cgroup::at_or_below(&p, &cg)))
            .await;
        if still && let Some(a) = reused.and_then(|k| self.attachments.get_mut(&k)) {
            // The main process starts after this answer: every socket it
            // creates is marked.
            a.in_place = false;
            a.coverage_unknown = false;
            self.write_record().await;
        }
        if !still {
            // The attachment stays and is reconciled like any other.
            return Outcome::Refused(
                crate::doc::ErrorCode::TargetChanged,
                format!(
                    "the requesting process ended or left {}'s control group before the attachment was acknowledged",
                    r.name
                ),
            );
        }
        Outcome::Attached
    }

    /// The effective handshakes (FR-GRP-2, D10): read at startup, asking
    /// for a manager reload only when one is missing or wrong; after a
    /// reload, with a manager reload first when the reload registered,
    /// deregistered or changed a handshake; and again after any manager
    /// reload, so that the status shows a mismatch one left. A reload's
    /// check is confirmed with its failed steps.
    async fn check_effective(&mut self) {
        let owed = self.owed.clone();
        let confirm = |t: &mut Self, failed: Vec<Failed>| {
            if let Some(Owed::Reload { seq, .. }) = &owed {
                t.confirmed = Some((*seq, failed));
            }
            t.owed = None;
        };
        let Some(manager) = self.manager.clone().filter(|_| !self.setup.bus_missing) else {
            self.effective.clear();
            confirm(self, Vec::new());
            return;
        };
        let Some(reloads) = self
            .units
            .as_ref()
            .filter(|u| u.link == Link::Connected)
            .map(|u| u.reloads)
        else {
            // Not connected: a reload's check cannot wait for it.
            if let Some(Owed::Reload { changed, .. }) = &owed {
                let failed = if *changed {
                    vec![Failed::ManagerReload("the system manager is not reachable".into())]
                } else {
                    Vec::new()
                };
                confirm(self, failed);
            }
            return;
        };
        if owed.is_none() && self.effective_read == Some(reloads) {
            return;
        }
        let expected = self.setup.expected.clone();
        // Every registered service, resolved afresh by the manager (one this
        // task has not seen yet included, such as a reload's new one).
        let names: Vec<String> = expected.keys().cloned().collect();
        let binary = effective::own_binary().unwrap_or_default();
        let classify = |read: BTreeMap<String, super::manager::Handshake>| -> BTreeMap<String, effective::State> {
            read.into_iter()
                .filter_map(|(n, (entries, drop_ins))| {
                    let e = expected.get(&n)?;
                    Some((n, effective::classify(&entries, &drop_ins, &binary, e)))
                })
                .collect()
        };
        let mut failed = Vec::new();
        let mut read_failed = false;
        let mut states = match manager.handshakes(names.clone()).await {
            Ok(r) => classify(r),
            Err(e) => {
                tracing::warn!("reading the registered services' handshakes: {e}");
                failed.push(Failed::Read(e));
                read_failed = true;
                self.effective.clone()
            }
        };
        // The namespace scenarios share the host's manager, whose reloads
        // their transient units do not survive on systemd 252: a test hook
        // keeps them from asking for it.
        let reload = !crate::test_hooks::no_manager_reload()
            && match &owed {
                Some(Owed::Startup) => states.values().any(|s| *s != effective::State::Effective),
                Some(Owed::Reload { changed, .. }) => *changed,
                None => false,
            };
        if reload {
            match manager.reload().await {
                Ok(()) => {
                    failed.clear();
                    read_failed = false;
                    states = match manager.handshakes(names).await {
                        Ok(r) => classify(r),
                        Err(e) => {
                            failed.push(Failed::Read(e));
                            read_failed = true;
                            states
                        }
                    };
                }
                Err(e) => {
                    tracing::warn!("asking the system manager to reload its units: {e}");
                    failed.push(Failed::ManagerReload(e));
                }
            }
        }
        // A reload's answer names the services it registered or changed
        // whose handshake does not match (a mismatch it did not cause stays
        // in the status, not in every later reload's answer).
        let concerned = |n: &String| match &owed {
            Some(Owed::Reload { services, .. }) => services.contains(n),
            _ => true,
        };
        for (n, s) in states.iter().filter(|(n, _)| concerned(n)) {
            if *s != effective::State::Effective {
                failed.push(Failed::Mismatch {
                    unit: n.clone(),
                    state: *s,
                });
            }
        }
        self.effective = states;
        if read_failed {
            // Read again at the next retry; a startup's owed check (and its
            // manager reload) stays owed.
            self.effective_read = None;
            self.schedule_retry();
            if matches!(owed, Some(Owed::Startup)) {
                return;
            }
        } else {
            self.effective_read = self.units.as_ref().map(|u| u.reloads);
        }
        confirm(self, failed);
    }

    fn fail(&mut self, g: &GroupSpec, cgroup: &str, reason: AttachmentFailure, errno: Option<i32>, detail: String) {
        let f = self.report(g, cgroup, reason, errno, detail);
        self.failures.insert((g.number, cgroup.to_owned()), f);
    }

    /// A failure, reported once per control group and cause (FR-GRP-1)
    /// and counted; a launch's is only reported, never retried (design
    /// note 15 D7 b).
    fn report(
        &mut self,
        g: &GroupSpec,
        cgroup: &str,
        reason: AttachmentFailure,
        errno: Option<i32>,
        detail: String,
    ) -> Failure {
        let f = Failure {
            key: g.key.clone(),
            number: g.number,
            unit: g.unit().map(str::to_owned),
            cgroup: cgroup.to_owned(),
            reason,
            errno,
            detail,
        };
        // An application's failures are reported once per user and cause
        // while any lasts, not once per scope: a user's programs choose
        // their scopes' names and can make new ones at will (M2, F3).
        let at = match (&g.key, launch::place_uid(cgroup)) {
            (GroupKey::Application(_), Some(u)) => app_marker(u),
            _ => cgroup.to_owned(),
        };
        if self.reported.insert((g.number, at, cause(&f))) {
            *self.failures_total.entry(g.key.to_string()).or_default() += 1;
            self.new_failures.push(f.clone());
        }
        f
    }

    /// The application markers of `reported` whose user has no failure of
    /// that cause left are dropped, at the periodic pruning only: a user
    /// making and removing failing scopes in a loop is reported at most
    /// once per pruning interval (M2).
    pub(super) fn prune_app_markers(&mut self) {
        let live: BTreeSet<(Number, String, String)> = self
            .failures
            .iter()
            .filter_map(|((n, path), f)| Some((*n, app_marker(launch::place_uid(path)?), cause(f))))
            .collect();
        self.reported
            .retain(|(n, at, c)| !at.starts_with(APP_MARKER) || live.contains(&(*n, at.clone(), c.clone())));
    }

    /// Writes the record when it changed; `false` when it could not be
    /// written (retried).
    async fn write_record(&mut self) {
        let record = Record {
            attachments: self
                .attachments
                .values()
                .map(|a| RecordEntry {
                    group: a.key.to_string(),
                    number: a.group.get(),
                    cgroup: a.cgroup.clone(),
                    cgroup_id: a.cgroup_id,
                    in_place: a.in_place,
                    coverage_unknown: a.coverage_unknown,
                    since: a.since.clone(),
                    origin: a.origin.clone(),
                })
                .collect(),
        };
        if self.record_written.as_ref() == Some(&record) {
            return;
        }
        let (r, record) = self.k(move |k| (k.write_record(&record), record)).await;
        match r {
            Ok(()) => {
                self.record_written = Some(record);
                self.record_error = None;
            }
            Err(e) => {
                tracing::warn!("writing the attachment record: {e}");
                self.record_error = Some(e);
                self.schedule_retry();
            }
        }
    }

    async fn remove_all(&mut self) -> Result<(), String> {
        let inv = self
            .k(|k| k.inventory())
            .await
            .map_err(|e| format!("{}: {e}", pins::dir().display()))?;
        let mut failed = Vec::new();
        for (_, path) in inv.pins {
            if !self.unlink(path.clone()).await {
                failed.push(path.display().to_string());
            }
        }
        self.attachments.clear();
        self.waiting.clear();
        self.write_record().await;
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("these pins could not be removed: {}", failed.join(", ")))
        }
    }

    fn snapshot(&self) -> Snapshot {
        let (not_followed, unmatched) = self.follow_reports();
        let usable_units = self.connected();
        let mut groups = Vec::new();
        let mut services = Vec::new();
        for g in &self.setup.groups {
            let attached: Vec<AttachedView> = self
                .attachments
                .values()
                .filter(|a| a.group == g.number)
                .map(|a| AttachedView {
                    cgroup: a.cgroup.clone(),
                    unit: g.unit().map(str::to_owned),
                    in_place: a.in_place,
                    coverage_unknown: a.coverage_unknown,
                    since: a.since.clone(),
                })
                .collect();
            let failed: Vec<String> = self
                .failures
                .values()
                .filter(|f| f.number == g.number)
                .map(|f| f.cgroup.clone())
                .collect();
            let mut pending = Vec::new();
            if attached.is_empty() && failed.is_empty() && self.setup.usable(g) {
                match self.resolution(g) {
                    Some(Ok(Some(p)))
                        if !self.conflicts.iter().any(|c| c.group == g.key)
                            && !self.holds_own.iter().any(|h| h.group == g.key) =>
                    {
                        pending.push(p);
                    }
                    None | Some(Err(_)) => pending.extend(g.unit().map(str::to_owned)),
                    _ => {}
                }
            }
            // FR-GRP-1's precedence: an application's wanted units and a
            // launcher group's scopes that a `unit` group covers.
            let mut covered: Vec<CoveredView> = Vec::new();
            if g.dynamic() {
                let wants = self.apps.wants.iter().filter(|(_, w)| w.group == g.number);
                covered.extend(wants.filter_map(|(p, w)| {
                    Some(CoveredView {
                        cgroup: p.clone(),
                        by: w.covered.clone()?,
                    })
                }));
                let launches = self.covered.iter().filter(|(_, c)| c.group == g.number);
                covered.extend(launches.map(|(p, c)| CoveredView {
                    cgroup: p.clone(),
                    by: c.by.clone(),
                }));
                covered.sort_by(|a, b| a.cgroup.cmp(&b.cgroup));
            }
            let unknown_pin = self
                .waiting
                .values()
                .any(|(n, why)| why.is_some() && matches!(n, Name::Group { group, .. } if *group == g.number));
            if g.is_service() {
                let unit = self.unit_of(g);
                let running = unit.is_some_and(|u| u.control_group.is_some());
                let answered = g.unit().and_then(|n| self.answered.get(n));
                let kept = answered.is_some_and(|a| !a.outcome.starts(a.fail_closed));
                let attachment = if let Some(a) = attached.first() {
                    if a.coverage_unknown {
                        ServiceAttachment::CoverageUnknown
                    } else if a.in_place {
                        ServiceAttachment::AttachedInPlace
                    } else {
                        ServiceAttachment::Attached
                    }
                } else if unknown_pin {
                    ServiceAttachment::CoverageUnknown
                } else if kept {
                    // Its last handshake stopped it, and it has not been
                    // seen running since (a run clears the answer), also
                    // while the manager cannot say whether it runs.
                    ServiceAttachment::KeptFromStarting
                } else if !self.setup.usable(g) {
                    if running || !usable_units {
                        ServiceAttachment::Unattached(Some(UnattachedReason::GroupsUnavailable))
                    } else {
                        ServiceAttachment::Stopped
                    }
                } else if !usable_units {
                    ServiceAttachment::Unattached(Some(UnattachedReason::ManagerUnreachable))
                } else if !running {
                    ServiceAttachment::Stopped
                } else if self.conflicts.iter().any(|c| c.group == g.key) {
                    ServiceAttachment::Unattached(Some(UnattachedReason::GroupConflict))
                } else {
                    ServiceAttachment::Unattached(answered.and_then(|a| match a.outcome {
                        Outcome::Unattached(r) => Some(r),
                        _ => None,
                    }))
                };
                services.push(ServiceView {
                    unit: g.unit().unwrap_or_default().to_owned(),
                    key: g.key.clone(),
                    terminal: g.terminal,
                    attachment,
                    handshake: g.unit().and_then(|n| self.effective.get(n)).copied(),
                });
            }
            groups.push(GroupView {
                key: g.key.clone(),
                number: g.number,
                designates: self.unit_of(g).filter(|u| u.known()).map(|u| u.id.clone()),
                attached,
                pending,
                failed,
                covered,
            });
        }
        Snapshot {
            tested: self.setup.tested.clone(),
            bus_missing: self.setup.bus_missing && self.setup.has_units(),
            link: self
                .setup
                .has_units()
                .then(|| self.units.as_ref().map_or(Link::Unreachable, |u| u.link)),
            groups,
            services,
            conflicts: self
                .conflicts
                .iter()
                .chain(self.apps.conflicts.values())
                .cloned()
                .collect(),
            failures: self.failures.values().cloned().collect(),
            unknown: self
                .waiting
                .iter()
                .filter_map(|(p, (_, why))| why.as_ref().map(|w| (p.display().to_string(), w.clone())))
                .collect(),
            foreign: self.foreign.clone(),
            failures_total: self.failures_total.clone(),
            record_error: self.record_error.clone(),
            holds_own: self.holds_own.clone(),
            watch_limits: self.watch_limits(),
            not_followable: self.not_followable(),
            not_followed,
            unmatched,
        }
    }

    fn publish(&mut self) -> Option<Published> {
        // Until the manager's connection gives its first outcome (within
        // its call deadline), nothing is published: a start would
        // otherwise show every service unattached for an unanswered
        // manager, and the status `degraded`, for the moment the
        // connection takes.
        if self.setup.has_units() && !self.setup.bus_missing && self.units.is_none() {
            return None;
        }
        let snapshot = self.snapshot();
        if self.last.as_ref() == Some(&snapshot) && self.new_failures.is_empty() && self.confirmed.is_none() {
            return None;
        }
        self.last = Some(snapshot.clone());
        Some(Published {
            snapshot,
            new_failures: std::mem::take(&mut self.new_failures),
            confirmed: self.confirmed.take(),
        })
    }
}

mod apps;
mod follow;
mod launch;
mod tree;

/// The bounds the findings name.
pub use follow::{RETAIN, RETAIN_PER_UID};
pub use tree::{Child, PER_MANAGER, Place, TREE_BOUND, WALK_PER_UID, join};

#[cfg(test)]
mod tests;
