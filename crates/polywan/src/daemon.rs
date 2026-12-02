//! The daemon (SPEC.md §12.2): one task owns all mutable state and reacts to
//! netlink notifications, probe reports, timers and signals by recomputing
//! the desired state and reconciling the kernel and nftables with it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use hyper::StatusCode;
use netlink_packet_route::RouteNetlinkMessage;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until};
use tracing::{debug, error, info, warn};

use crate::api::{Action, Answer, Order};
use crate::applied;
use crate::checks;
use crate::config::{self, Diagnostic, FirewallMode, OnShutdown, Resolved};
use crate::detect;
use crate::discover::{self, Discovered};
use crate::doc::answer::{DrainAnswer, FailedStep, ForgetAnswer, ReloadAnswer, StrategyWithoutCandidates};
use crate::doc::event::{AddressesChange, LinkChange, LinkState, ReloadChanges, ReloadStep, ResetCounts, RouteFailure};
use crate::doc::finding::logged;
use crate::doc::{
    Channel, CheckFinding, CheckSeverity, Code, ErrorCode, Feature, Finding, ForgetResult, HealthState, Object,
    ObjectKind, PortalEndReason, ReloadResult, RepairedKind, SelectionReason, Severity, StartKind, StepKind,
    WriteResult,
};
use crate::events::{self, Bus, EventBody, NewEvent};
use crate::external;
use crate::forwarding;
use crate::health::{self, Hysteresis, Machine, Reason, Round};
use crate::inbox::Item;
use crate::model::{Family, FieldValue, Number, PathKey, SelectionKey, UplinkId};
use crate::netlink::{Client, Message, Notification, Subscription, groups, msg};
use crate::nft;
use crate::nftctl;
use crate::nftscan;
use crate::observer;
use crate::offload::PppOnce;
use crate::offload::retire::Cause;
use crate::plan::{self, Input, Layout, PathInput, RuleKind};
use crate::probe;
use crate::quality;
use crate::reconcile::{self, DiffInput, Failure, FailureKind, Op};
use crate::schedule::{Cadence, Periods, Role, Schedule};
use crate::sdnotify;
use crate::select;
use crate::state::{self, Checkpoint, Data, InstanceLock, Manifest, PathCheckpoint, StateDir};
use crate::status::{self, Status};
use crate::sysctl;
use crate::system::{Change, Scope, System};
use crate::worker::{self, Done, InspectJob, Io, Lanes, Lost, NftJob, PersistJob, SysctlScope};

pub struct Options {
    pub config: PathBuf,
    pub dry_run: bool,
    pub reset_state: bool,
    pub lock: PathBuf,
}

/// A startup refused by the configuration (§9): it cannot be read, parsed
/// or validated, a configured path fails FR-CFG-5, a configured account is
/// absent or prohibited, or it conflicts with the manifest's structural
/// settings or uplink identities. `run` exits with status 78, which the
/// unit does not restart (IMPL-10).
#[derive(Debug)]
pub struct ConfigRefused(pub String);

impl std::fmt::Display for ConfigRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigRefused {}

/// One configured path at runtime.
struct PathRuntime {
    discovered: Option<Discovered>,
    machine: Machine,
    since_ms: u64,
    generation: u64,
    /// The prober and its schedule (FR-PROBE-4, design note 12 D5), while
    /// the path is ready.
    prober: Option<(probe::Prober, Schedule)>,
    /// The role of the last evaluation, while the path is ready.
    role: Option<Role>,
    /// The last round failed while the path stayed `up`: the fast cadence.
    fast: bool,
    /// Rounds started per kind since the daemon started
    /// (`polywan_probe_rounds_total`), and the end of the last completed one.
    rounds: [u64; 4],
    last_round: Option<std::time::SystemTime>,
    /// The last completed round passed.
    last_passed: Option<bool>,
    /// Samples of the last rounds of the current probing generation, their
    /// statistics, and whether a quality gate is violated (FR-PROBE-5).
    window: quality::Window,
    stats: quality::Stats,
    violating: bool,
    /// The gates the last completed round violated, when it passed
    /// reachability (FR-PROBE-5).
    violated: Vec<status::QualityGate>,
    /// UDP recovery's last evaluation of the path (FR-API-6).
    recovery_last: Option<status::PathRecovery>,
    /// Since when an automatic IPv6 gateway is awaited on a usable link,
    /// and whether the FR-SYS-3 warning was given.
    gateway_wait: Option<(Instant, bool)>,
    /// Since when the path's probing waits for its probe route and rules
    /// (FR-PROBE-4).
    probe_wait: Option<(Instant, probe::Spec)>,
    /// Since when UDP recovery's cause holds (FR-UDP-1).
    failing_since: Option<Instant>,
    /// The roaming hold since a loss of carrier (FR-HEALTH-3).
    hold: Option<crate::hold::Hold>,
    /// The current loss of carrier was already judged (a hold started,
    /// refused or ended, or the history lost): no hold until the carrier
    /// is back (Codex PK12B-C16).
    episode: bool,
    /// The number of the table re-read (`rereads_sent`) that confirms an
    /// expiry of the hold's default: one sent after the expiry was seen;
    /// once it has completed, an expiry the view still shows is confirmed
    /// (Codex PK12B-C20, C22, Fable F8, F9).
    hold_reread: Option<u64>,
    /// The path has returned through the hold in this run: a loss of
    /// carrier is held again only once it has been `up` a minute without
    /// interruption (owner's decision 30; `since_ms` holds since when).
    hold_returned: bool,
    /// The diagnostic batch of the current `down` episode (FR-PROBE-6).
    batch: crate::batch::Batch,
    /// The link state last reported (`path_link_changed`, FR-DISC-5).
    link: Option<LinkState>,
    /// The values last observed, which address and gateway events compare
    /// (E8): kept while the path is not ready.
    observed: Observed,
}

/// A path's observed source and gateway (`None` until first observed on a
/// ready path; the gateway's inner `None` is device-only) and its local
/// addresses.
#[derive(Clone, Debug, Default)]
struct Observed {
    source: Option<std::net::IpAddr>,
    gateway: Option<Option<std::net::IpAddr>>,
    locals: Option<BTreeSet<std::net::IpAddr>>,
}

impl PathRuntime {
    fn new(discovered: Option<Discovered>, machine: Machine) -> PathRuntime {
        PathRuntime {
            discovered,
            since_ms: now_ms(),
            generation: 0,
            prober: None,
            role: None,
            fast: false,
            rounds: [0; 4],
            last_round: None,
            last_passed: None,
            window: quality::Window::default(),
            stats: quality::Stats::default(),
            violating: false,
            violated: Vec::new(),
            recovery_last: None,
            gateway_wait: None,
            probe_wait: None,
            failing_since: machine.failing().then(Instant::now),
            hold: None,
            episode: false,
            hold_reread: None,
            hold_returned: false,
            batch: crate::batch::Batch::default(),
            link: None,
            observed: Observed::default(),
            machine,
        }
    }

    /// Ready and `down`: the diagnostic batch's paths (FR-PROBE-6).
    fn ready_down(&self) -> bool {
        self.machine.is_ready() && !self.machine.is_up()
    }

    /// When this path's diagnostic batch is due: ready, `down`, probed.
    fn batch_due(&self) -> Option<std::time::Instant> {
        self.batch.due().filter(|_| self.prober.is_some() && self.ready_down())
    }

    /// After a change of the machine: the cause's start, kept while it
    /// holds (FR-UDP-1). Returns whether it started.
    fn note_cause(&mut self) -> bool {
        if !self.machine.failing() {
            self.failing_since = None;
        } else if self.failing_since.is_none() {
            self.failing_since = Some(Instant::now());
            return true;
        }
        false
    }
}

/// How often the suspend offset is compared at least (FR-PROBE-4).
const SUSPEND_CHECK: Duration = Duration::from_secs(1);

/// A resume from a suspend (FR-PROBE-4, PK12-D9): the resynchronisation it
/// waits for, by number, and whether it has been applied.
#[derive(Clone, Copy, Debug)]
struct Resume {
    needed: u64,
    dumped: bool,
    /// Failed dumps since the resume.
    failed: u8,
}

/// Failed resynchronisations after which a resume probes on the last view.
const RESUME_FAILURES: u8 = 3;

/// After a resume's resynchronisation: the paths whose readiness the
/// resynchronised view leaves in doubt, probed once `evaluate` ran on it
/// (Codex PK12B-C3); the others are probed at once.
type ResumePending = BTreeSet<PathKey>;

/// The periods of an uplink's cadences (FR-PROBE-4).
fn periods(u: &config::ResolvedUplink) -> Periods {
    let h = &u.health;
    Periods::new(h.interval, h.standby_interval, h.timeout, h.attempts)
}

/// A path that is `up` with failed rounds towards `fall`: suspected when
/// it is in use (FR-PROBE-4).
fn suspected(m: &Machine) -> bool {
    m.is_up() && m.failures() > 0
}

/// FR-SYS-3: how long an IPv6 path waits for a discovered gateway, after
/// startup or after its link comes up, before the warning.
const GATEWAY_WARNING: Duration = Duration::from_secs(30);

/// How long a path's probing waits at most for its probe route and rules
/// (FR-PROBE-4): a cold installation under load takes a few seconds.
const PROBE_WAIT: Duration = Duration::from_secs(10);

/// [`GATEWAY_WARNING`], or the delay a scenario sets (test hooks).
fn gateway_warning() -> Duration {
    crate::test_hooks::gateway_warning(GATEWAY_WARNING)
}

/// A path's mark assignment in the nftables table: the path and the
/// interface its rules match.
type Assignment = (PathKey, String);

/// FR-REC-3: the configured paths whose assignments the table does not
/// hold (`known`: the assignments last applied, or adopted at startup), a
/// family added to an uplink or an uplink moved to another interface
/// included. They join the balancing and policy routes only after the
/// replacement installs them; without a known table, none is held back.
fn unassigned(configured: &BTreeSet<Assignment>, known: Option<&BTreeSet<Assignment>>) -> BTreeSet<PathKey> {
    known.map_or_else(BTreeSet::new, |known| {
        configured.difference(known).map(|(k, _)| *k).collect()
    })
}

/// Names owed to the manifest: the last name of each permanent address,
/// and the renames of each identification change in order.
#[derive(Clone, Debug, Default)]
struct Names {
    last_names: BTreeMap<String, String>,
    renames: Vec<Vec<(String, String)>>,
}

impl Names {
    fn is_empty(&self) -> bool {
        self.last_names.is_empty() && self.renames.is_empty()
    }

    /// `later` after these.
    fn merge(&mut self, later: Names) {
        self.last_names.extend(later.last_names);
        self.renames.extend(later.renames);
    }

    /// Whether a rename gives `name`.
    fn renames_to(&self, name: &str) -> bool {
        self.renames.iter().flatten().any(|(_, to)| to == name)
    }
}

/// Retry state after a failed application (FR-REC-5).
struct Retry {
    at: Instant,
    backoff: Duration,
}

impl Retry {
    /// The retry after one more failure of an attempt last retried as
    /// `previous`: 1 s, doubling up to 60 s (FR-REC-5).
    fn after(previous: Option<&Retry>) -> Retry {
        let backoff = previous.map_or(Duration::from_secs(1), |r| (r.backoff * 2).min(Duration::from_secs(60)));
        Retry {
            at: Instant::now() + backoff,
            backoff,
        }
    }
}

/// The backoff key of a failed application of the global sysctls.
const SYSCTL_ATTEMPT: &str = "sysctls";

/// The backoff key of a failed nftables application.
const NFT_ATTEMPT: &str = "nftables";

/// The backoff key of a failed restoration of relinquished sysctls.
const RELINQUISH_ATTEMPT: &str = "relinquish";

/// The backoff key of a failed removal of the offload objects (FR-OFL-9:
/// retried under FR-REC-5).
const OFFLOAD_REMOVAL_ATTEMPT: &str = "offload removal";

/// The backoff key of a failed confirming read (IMPL-4).
const CONFIRM_ATTEMPT: &str = "confirming read";

/// The backoff key of an operation: the operation itself, so that a newer
/// desired state that changes it retries at once (FR-REC-5).
fn op_key(op: &Op) -> String {
    format!("{op:?}")
}

/// FR-COEX-4 bookkeeping for one kind of artifact.
#[derive(Default)]
struct Ownership {
    removals: VecDeque<Instant>,
    conflict: bool,
    clean_reconciliations: u8,
    trial: Trial,
    /// What the trials since the last full reconciliation restored: the
    /// removal of one of them ends the trials (PK7-F10).
    released: Vec<Removed>,
}

/// An artifact a third party removed, as FR-COEX-4's trials tell them apart.
#[derive(Clone, Debug, PartialEq)]
enum Removed {
    /// A rule: its family, priority and shape.
    Rule(Family, u32, Option<(crate::plan::Selector, crate::plan::Action)>),
    /// A route, by its key (family, table, destination).
    Route(crate::plan::RouteKey),
    Table,
    /// A sysctl, by its key.
    Setting(String),
}

impl Removed {
    fn rule(r: &crate::netlink::msg::ObservedRule) -> Removed {
        Removed::Rule(r.family, r.priority, r.shape.clone())
    }

    /// The artifact `artifact_repaired` names (E7).
    fn artifact(&self) -> String {
        match self {
            Removed::Rule(family, priority, shape) => {
                let mut text = format!("{family} rule at priority {priority}");
                if let Some((s, _)) = shape {
                    if let Some(a) = s.source {
                        text += &format!(" from {a}");
                    }
                    if let Some(d) = s.destination {
                        text += &format!(" to {d}");
                    }
                    if let Some((v, m)) = s.fwmark {
                        text += &format!(" fwmark {v:#x}/{m:#x}");
                    }
                    if let Some(o) = &s.oif {
                        text += &format!(" oif {o}");
                    }
                }
                text
            }
            Removed::Route((family, table, destination)) => match destination {
                Some(d) => format!("{family} route {d} in table {table}"),
                None => format!("{family} default route in table {table}"),
            },
            Removed::Table => format!("nftables table inet {}", nft::TABLE),
            Removed::Setting(key) => sysctl::dotted(key),
        }
    }
}

/// FR-COEX-4's trial repair of a kind while its conflict is active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Trial {
    /// Due 5 s after the last observed third-party removal of the kind.
    Waiting(Instant),
    /// Made (it restored something held); a removal of what it restored
    /// ends the trials until the next full reconciliation.
    Made,
    #[default]
    Spent,
}

/// How long a kind in conflict goes without an observed third-party
/// removal before its trial repair (FR-COEX-4).
const TRIAL_AFTER: Duration = Duration::from_secs(5);

/// A full reconciliation in progress (FR-COEX-4, design note 7 PK7-F9): it
/// counts as clean once both its dump and its nftables inspection
/// completed without a third-party removal since it began.
#[derive(Clone, Copy, Debug)]
struct FullRound {
    dumped: bool,
    inspected: bool,
    removals: u64,
}

/// The command of the control socket in progress (FR-API-3).
enum Active {
    /// The drain intent is being written (FR-SEL-3).
    Persisting {
        seq: u64,
        uplink: UplinkId,
        drain: bool,
        force: bool,
        left: Vec<StrategyWithoutCandidates>,
        reply: oneshot::Sender<Answer>,
        /// [`Order::received`]: the start of the wait for the application.
        received: Instant,
    },
    /// A reload requested through the API: answered when it ends, with its
    /// errors or, once committed, when applied (FR-API-3).
    Reloading {
        reply: oneshot::Sender<Answer>,
        /// The digest the client read (FR-CFG-9).
        if_digest: Option<String>,
        /// [`Order::received`].
        received: Instant,
    },
    /// `forget KIND NAME` in the persistence lane (FR-MARK-4).
    Forgetting {
        seq: u64,
        reply: oneshot::Sender<Answer>,
        /// [`Order::received`].
        received: Instant,
    },
    /// `forget uplink NAME` waiting for its label clear and the id's
    /// release, answered `incomplete` after [`COMMAND_WAIT`] (design note
    /// 10 D6).
    Clearing {
        key: String,
        number: u8,
        since: Instant,
        reply: oneshot::Sender<Answer>,
    },
    /// Applied when the applied generation reaches `target`, which the pass
    /// after the change sets (FR-REC-5).
    Applying {
        target: Option<u64>,
        since: Instant,
        answer: Pending,
        reply: oneshot::Sender<Answer>,
    },
}

/// What an applied command answers (FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pending {
    Drain {
        uplink: String,
        drained: bool,
        left: Vec<StrategyWithoutCandidates>,
    },
    /// The digest of the bytes captured and the warnings of the
    /// validation (FR-CFG-8); the groups task's check of the registered
    /// services' handshakes, awaited by its sequence, and its failed steps
    /// (FR-GRP-2, FR-CFG-7).
    Reload {
        digest: Option<String>,
        findings: Vec<CheckFinding>,
        handshakes: Option<u64>,
        handshake_steps: Vec<CheckFinding>,
    },
    /// A portal-login window opened or extended (FR-PORTAL-1): its answer,
    /// completed from the state once applied ([`Daemon::portal_answer`]).
    Portal(crate::doc::answer::PortalLoginAnswer),
    /// A portal-login window ended (FR-PORTAL-2).
    PortalEnd { uplink: String },
}

impl Pending {
    /// The test hook step before the answer (AS-46).
    fn step(&self) -> &'static str {
        match self {
            Pending::Drain { drained: true, .. } => "respond drain",
            Pending::Drain { drained: false, .. } => "respond undrain",
            Pending::Reload { .. } => "respond reload",
            Pending::Portal(_) => "respond portal-login",
            Pending::PortalEnd { .. } => "respond portal-login end",
        }
    }

    /// The answer once applied in `generation`, or with the steps that
    /// failed: `partial`, status 200 (FR-API-3, FR-REC-5).
    fn answer(self, generation: Option<u64>, failed: Vec<FailedStep>) -> Answer {
        let partial = !failed.is_empty();
        let result = if partial {
            WriteResult::Partial
        } else {
            WriteResult::Applied
        };
        match self {
            Pending::Portal(mut a) => {
                a.result = result;
                a.generation = generation;
                a.failed_steps = failed;
                Answer::json(StatusCode::OK, &a)
            }
            Pending::PortalEnd { uplink } => Answer::json(
                StatusCode::OK,
                &crate::doc::answer::PortalLoginEndAnswer {
                    result,
                    uplink,
                    ended: true,
                    generation,
                    failed_steps: failed,
                },
            ),
            Pending::Drain { uplink, drained, left } => Answer::json(
                StatusCode::OK,
                &DrainAnswer {
                    result: if partial {
                        WriteResult::Partial
                    } else {
                        WriteResult::Applied
                    },
                    uplink,
                    drained,
                    generation,
                    failed_steps: failed,
                    strategies_without_candidates: left,
                },
            ),
            Pending::Reload {
                digest,
                mut findings,
                handshake_steps,
                ..
            } => {
                let partial = partial || !handshake_steps.is_empty();
                findings.splice(0..0, handshake_steps);
                let failed = failed
                    .iter()
                    .filter_map(|f| {
                        logged(CheckFinding::new(
                            Channel::FailedStep,
                            Code::ApplyFailed,
                            CheckSeverity::Error,
                            Object::new(ObjectKind::Artifact, f.kind.as_str()),
                            format!("{} failed", f.operation),
                            f.errno.map_or_else(String::new, |e| format!("errno {e}")),
                        ))
                    })
                    .collect::<Vec<_>>();
                findings.splice(0..0, failed);
                let answer = ReloadAnswer {
                    result: if partial {
                        ReloadResult::Partial
                    } else {
                        ReloadResult::Applied
                    },
                    digest,
                    findings,
                    generation,
                };
                Answer::json(StatusCode::OK, &answer)
            }
        }
    }
}

/// A committed reload until its application completes (`config_reloaded`,
/// FR-EV-1; design note 17 E1): for every reload, SIGHUP's included, with
/// the reload's answer's rule (FR-API-3): `applied` once the applied
/// generation includes it and the groups task confirmed the registered
/// services' handshakes, `partial` at its first failed step (a failed
/// handshake included). A reload committed before any pass set this one's
/// target ends it as `superseded`; one whose target was set completes on
/// its own evidence (Codex PK17B-1).
struct ReloadApplication {
    /// The commit's number in this run: a reload's identity, which its
    /// digest is not (two reloads can read the same bytes; Codex PK17B-7).
    id: u64,
    old: String,
    new: String,
    added: ReloadChanges,
    removed: ReloadChanges,
    handed_back: Vec<Family>,
    /// The generation that includes it, set by the pass after the commit.
    target: Option<u64>,
    /// The groups task's check of the handshakes, awaited by its sequence.
    handshakes: Option<u64>,
    steps: Vec<ReloadStep>,
}

/// How long a command waits for its application before it answers that
/// it is still pending (within the API's deadline, FR-API-4).
const COMMAND_WAIT: Duration = Duration::from_secs(8);

/// How long UDP recovery's evaluation and a deleting reset in flight
/// outlive a change of the loaded table in external mode without a
/// matching comparison (PK10-R29).
const EXTERNAL_GRACE: Duration = Duration::from_secs(5);

/// A label clear in the conntrack lane, then the id's release in the
/// persistence lane (FR-MARK-4, design note 10 D6).
/// A portal-login window's sweep in the conntrack lane (FR-KS-4).
struct Sweeping {
    seq: u64,
    id: UplinkId,
    /// The line's window generation when the sweep started.
    epoch: u64,
    cancel: crate::flows::Cancel,
}

struct Clearing {
    seq: u64,
    key: String,
    number: u8,
    /// The pending clear's record, which the release must match.
    since: String,
    cancel: crate::flows::Cancel,
    /// The entries cleared, once the clear completed and the release runs.
    cleared: Option<u64>,
}

/// A recent release, so that a repeated `forget uplink NAME` reports it
/// (PK10-D10).
struct Receipt {
    key: String,
    number: u8,
    cleared: u64,
}

/// Releases remembered for repeated `forget` commands.
const RECEIPTS: usize = 16;

/// A reset in the conntrack lane (FR-UDP-6). Its answer waits apart from
/// the command in progress, so that other commands go on meanwhile, and
/// is `busy` after [`api::RESET_WAIT`] (FR-API-4).
struct Resetting {
    seq: u64,
    since: Instant,
    reply: Option<oneshot::Sender<Answer>>,
    /// The uplink named, the event's object.
    uplink: Option<String>,
    dry_run: bool,
    cancel: crate::flows::Cancel,
    /// What the reset judges from the configuration: a reload changing
    /// them cancels it (PK10-R1).
    inputs: ResetInputs,
}

/// The paths and downlinks a reset judges.
type ResetInputs = (Vec<crate::flows::ResetPath>, BTreeSet<u32>);

/// A not-connecting overlay's line (FR-KS-13, design note 10 D13): what
/// its transport tried when looked up, the line its entries named, and
/// when: the lookup is done again once the routing applied changes (the
/// transport may move) or after [`LINE_REFRESH`]; a failed lookup is not
/// tried again before `retry` (PK10-R28).
struct TransportLine {
    key: crate::overlay::track::NotConnecting,
    line: Option<String>,
    generation: u64,
    at: Instant,
    retry: Instant,
}

/// How long a not-connecting overlay's line stands without a new lookup.
const LINE_REFRESH: Duration = Duration::from_secs(60);

/// A recovery evaluation in the conntrack lane (FR-UDP-3): one uplink's
/// failed paths with the H and D it judges; cancelled when they change.
struct Recovering {
    seq: u64,
    /// The uplink's name, or a removed uplink's key.
    uplink: String,
    keys: Vec<(PathKey, crate::recovery::Judged)>,
    cancel: crate::flows::Cancel,
}

/// The settings of one scope and whether they are managed or only checked.
type SysctlJob = (Vec<sysctl::Setting>, bool);

/// The nftables transaction being applied by the nftables lane (IMPL-4).
struct NftFlight {
    seq: u64,
    table: Arc<nft::Table>,
    configured: BTreeSet<Assignment>,
    /// A table replacement (`Change::Replace`), which resets the counters
    /// and gives the structural baseline; an element transaction does
    /// neither (design D10).
    replace: bool,
    /// The count of third-party changes of the table when it started: a
    /// change observed meanwhile is repaired by another replacement.
    changes: u64,
    /// The count of nftables overruns when it started: a replacement that
    /// started after the last one discharges it.
    overruns: u64,
    /// A retirement (`Change::Retire`, or a replacement carrying the
    /// offload objects) that the scheduler counts (FR-OFL-5).
    retirement: bool,
    /// An element change of sets forwarded packets meet: it retires at its
    /// completion (FR-OFL-5, `nft::Table::forwarded_sets`).
    forwarded_elements: bool,
    /// Dispatched after a reload's commit: a replacement carrying the
    /// objects is that reload's retirement (Fable PK11A-F24).
    after_reload: bool,
    /// FR-OFL-9's sequence when it was dispatched (`offload::Runtime::epoch`).
    epoch: u64,
    /// The change is the offload objects' removal by fixed names
    /// (`Change::RemoveOffload`, FR-OFL-9).
    removal: bool,
    /// Applied in two phases (FR-OFL-5 as amended, `worker::Phases`): it
    /// carries the offload objects while old ones may remain.
    phased: bool,
    /// A change of the offload objects alone (`Change::Offload`, Codex
    /// PK11B-T81..T85): a retirement that changes the table's structure,
    /// read back, and resets no counter.
    offload_only: bool,
}

impl NftFlight {
    /// A replacement of a table carrying the offload objects.
    fn replace_with_objects(&self) -> bool {
        self.replace && self.table.flowtable.is_some()
    }

    /// A `Change::Retire`: the table's structure and assignments stay.
    fn retire_only(&self) -> bool {
        self.retirement && !self.replace
    }

    /// Its outcome in FR-OFL-9's sequence (`ok`: it committed).
    fn sequence(&self, rt: &mut crate::offload::Runtime, ok: bool) -> crate::offload::Sequence {
        let objects = self.replace_with_objects() || self.offload_only;
        rt.sequence(self.epoch, &self.table, self.replace, objects, self.retirement, ok)
    }
}

/// A reload in progress: validated on the I/O runtime, then bound in the
/// manifest by the persistence lane, then committed (FR-CFG-3).
enum ReloadPhase {
    Validating(u64),
    /// The API listeners of the new configuration are being bound.
    Preparing {
        seq: u64,
        config: Arc<Resolved>,
        checked: ReloadMeta,
    },
    Binding {
        seq: u64,
        /// The preparation of the API listeners (FR-API-1).
        api: u64,
        config: Arc<Resolved>,
        drained: BTreeSet<UplinkId>,
        checked: ReloadMeta,
    },
    /// The manifest is written; the API manager serves the prepared
    /// listeners (A10): the reload commits once it has.
    Committing {
        seq: u64,
        api: u64,
        config: Arc<Resolved>,
        drained: BTreeSet<UplinkId>,
        checked: ReloadMeta,
    },
}

/// What a validated reload answers besides its result: the digest of the
/// bytes captured and the warnings of its validation (FR-CFG-8).
#[derive(Clone, Debug, Default)]
struct ReloadMeta {
    digest: Option<String>,
    warnings: Vec<Diagnostic>,
    /// The new configuration's WireGuard files, read before the commit so
    /// that its first table cuts their `AllowedIPs` (PK9-R24).
    files: crate::endpoints::Read,
    /// Its groups' availability test (FR-GRP-1), applied at the commit.
    groups: Option<crate::groups::check::Checked>,
}

/// The findings of the nftables inspections that the status shows.
#[derive(Debug, Default)]
struct NftFindings {
    /// Other software writing PolyWAN's label bits or mark field (FR-CT-6,
    /// FR-ROUTE-10), from the full reconciliations' listings.
    writers: Vec<Finding>,
    /// External mode's comparison (FR-FW-2, FR-KS-8).
    external: Vec<Finding>,
    /// Forwarding blocked by another firewall (FR-FW-7).
    forwarding: Vec<Finding>,
    /// The kill switch's detections (FR-KS-1, FR-KS-6).
    kill_switch: Vec<Finding>,
    /// FR-KS-12's findings, from the record of rejected packets.
    local: Vec<Finding>,
    /// `firewall.nft_path` runs `nft` as its child (FR-OFL-5).
    forks: Vec<Finding>,
    /// FR-UDP-5's SIP helper assignments: nftables rules, and iptables-nft
    /// rules from its own listing.
    sip: Vec<Finding>,
    sip_iptables: Vec<Finding>,
    /// The offload scanner's findings (FR-OFL-7, FR-CT-4).
    scan: Vec<Finding>,
    /// The traffic-control reading's (FR-OFL-7, owner O7).
    tc: Vec<Finding>,
}

impl NftFindings {
    fn all(&self) -> impl Iterator<Item = &Finding> {
        self.writers
            .iter()
            .chain(&self.external)
            .chain(&self.forwarding)
            .chain(&self.kill_switch)
            .chain(&self.local)
            .chain(&self.forks)
            .chain(&self.sip)
            .chain(&self.sip_iptables)
            .chain(&self.scan)
            .chain(&self.tc)
    }
}

/// Replaces `old` with `new`, each lasting finding keeping its first time;
/// logs the findings that appear and those that clear, except those with a
/// lifecycle event, whose log line logs them (E9): [`crate::incident`]
/// derives `detection_changed` at publication, the state events
/// (`overlay_changed`, `vpn_default_changed`, `offload_changed`) carry
/// their codes. Returns whether anything changed.
fn replace_findings(old: &mut Vec<Finding>, new: Vec<Finding>) -> bool {
    replace_logging(old, new, |f| f.code().meta().lifecycle.is_none())
}

/// [`replace_findings`] logging the findings `log` selects: a damped
/// lifecycle event logs the others (FR-EV-4).
fn replace_logging(old: &mut Vec<Finding>, new: Vec<Finding>, log: impl Fn(&Finding) -> bool) -> bool {
    let new = keep_since(old, new);
    if new == *old {
        return false;
    }
    let same = |a: &Finding, b: &Finding| a.code() == b.code() && a.object() == b.object();
    for f in new.iter().filter(|f| log(f) && !old.iter().any(|o| same(o, f))) {
        warn!("{} {}", f.code().as_str(), f.summary());
    }
    for f in old.iter().filter(|o| log(o) && !new.iter().any(|f| same(o, f))) {
        info!("{} cleared: {}", f.code().as_str(), f.summary());
    }
    *old = new;
    true
}

/// The log line of an emitted event (FR-EV-3, E9): one per event, the
/// damped ones as damped (FR-EV-4), so that the log sees the events the
/// ring and the notifiers see. `apply_failed` keeps its line where it fails,
/// which also carries the error the event leaves out (FR-API-2), and
/// `path_state_changed` its line with the uplink's id and the states.
fn log_event(e: &NewEvent) {
    use crate::doc::EventType as T;
    let kind = e.body.type_str();
    let object = e.object.label();
    let code = e.code.map(|c| c.as_str()).unwrap_or_default();
    let Some((old, new, changes)) = crate::damp::states(&e.body) else {
        match e.body.event_type() {
            T::ApplyFailed | T::PathStateChanged => {}
            T::StatusDegraded
            | T::ReloadFailed
            | T::GroupAttachmentFailed
            | T::LaunchNotFollowed
            | T::OutageStarted => {
                warn!(%object, code, "{kind}: {}", e.message)
            }
            _ => info!(%object, code, "{kind}: {}", e.message),
        }
        return;
    };
    let raised =
        e.code.is_some() && new.as_ref().and_then(|v| v.get("state")).and_then(|v| v.as_str()) == Some("active");
    let text = |v: &Option<serde_json::Value>| v.as_ref().map(ToString::to_string).unwrap_or_default();
    let (old, new, changes) = (text(old), text(new), changes.unwrap_or(1));
    if raised {
        warn!(%object, code, %old, %new, changes, "{kind}: {}", e.message);
    } else {
        info!(%object, code, %old, %new, changes, "{kind}: {}", e.message);
    }
}

/// The blocks whose identity matches a device, with that identity
/// (FR-API-6).
fn matched_identities(
    identification: &crate::identify::Identification,
) -> impl Iterator<Item = (crate::identify::Block, crate::config::Identity)> + '_ {
    identification
        .entries
        .iter()
        .filter(|(_, e)| matches!(e.matched, crate::identify::Match::Device(_)))
        .map(|(b, e)| (*b, e.identity.clone()))
}

/// The offload reasons the ruleset scanner sets and clears (FR-OFL-7).
const SCANNED: [Code; 8] = [
    Code::OffloadEstablishedRule,
    Code::OffloadNfqueue,
    Code::OffloadMarkWrite,
    Code::OffloadChainPriority,
    Code::OffloadIptablesLegacy,
    Code::OffloadConntrackZone,
    Code::OffloadBridgeFilter,
    Code::OffloadInspectionIncomplete,
];

/// Whether an offload reason is the traffic-control reading's: its codes
/// carry the interface, the scanner's `offload_inspection_incomplete` none.
fn tc_reason(r: &crate::offload::state::Reason) -> bool {
    r.code == Code::OffloadTcMarkFilter || (r.code == Code::OffloadInspectionIncomplete && r.interface.is_some())
}

/// The status findings of the writers of PolyWAN's labels and marks
/// (FR-CT-6, FR-ROUTE-10) among a ruleset inspection's.
fn writer_findings(found: &checks::Findings, since: &str) -> Vec<Finding> {
    found
        .items
        .iter()
        .filter(|d| matches!(d.code, Code::ForeignLabelWriter | Code::ForeignMarkWriter))
        .filter_map(|d| d.status_finding(since))
        .collect()
}

struct Daemon {
    cfg: Resolved,
    /// The status's bindings and their findings, refreshed when the
    /// manifest or the configuration changes, never per snapshot.
    bindings: (status::Bindings, Vec<Finding>),
    /// The findings of the running configuration that the status shows
    /// (FR-CFG-14, FR-CFG-16), from its validation's warnings.
    config_findings: Vec<Finding>,
    /// FR-CFG-18: since when the file on disk differs from the running
    /// configuration, and the finding that says so once 60 s have passed;
    /// FR-CFG-7: the finding of a different file at the default path.
    file_differs_since: Option<Instant>,
    file_findings: Vec<Finding>,
    /// The findings of the nftables inspections that the status shows.
    nft_findings: NftFindings,
    /// FR-FW-7's state, from the counters read every 10 s.
    forward_watch: forwarding::Watch,
    /// The last listing of the chains, for FR-FW-7's text.
    forward_chains: nftscan::ForwardChains,
    /// FR-KS-6's recent rejections, from the same counters.
    rejections: detect::Rejections,
    /// FR-KS-9's record of rejected packets, from the same listing, and
    /// the status it gives.
    ks: crate::record::Tracker,
    ks_status: status::KillSwitchStatus,
    /// The marked router sockets of the last socket read, with their
    /// holders (FR-KS-9's evidence, PK9-D18).
    marked: Vec<crate::record::Marked>,
    /// The last socket read could not list UDP sockets (no `udp_diag`).
    udp_unreadable: bool,
    /// FR-KS-10's bootstrap windows.
    windows: crate::bootstrap::Windows,
    /// FR-PORTAL-1's portal-login window.
    portal: crate::portal::Portal,
    /// A reading of the counters is in flight, with the count of
    /// replacements dispatched when it was (a replacement resets the
    /// counters: a reading that may span one is discarded); when the next
    /// one is due.
    /// The counters' reading in flight: its sequence number, the count of
    /// replacements and of changes of the offload objects alone dispatched
    /// when it began (Codex PK11B-T90).
    counters_flight: Option<(u64, u64, u64)>,
    /// Changes of the offload objects alone dispatched: they may re-create
    /// failure counters, so that a reading across one skips them.
    offload_changes_dispatched: u64,
    /// A reading of the counters waits for the replacement in flight
    /// (Fable PK11A-F22).
    counters_after: bool,
    next_counters: Instant,
    /// A read of the configuration file is in flight (FR-CFG-18).
    file_check: bool,
    config_path: PathBuf,
    /// The I/O thread; taken at shutdown, which stops its lanes.
    io: Option<Io>,
    lanes: Lanes,
    /// Sequence numbers of the jobs given to the lanes.
    seq: u64,
    nft_flight: Option<NftFlight>,
    /// The nftables changes that alter the table's listing (replacements
    /// and element changes; not a retirement, which keeps it, Fable
    /// PK11A-F21) and the whole-table replacements dispatched so far: a
    /// listing of PolyWAN's table, or of its counters, taken on the
    /// inspection lane while one was dispatched may predate it (design note
    /// 11 D5, Fable PK11-F6).
    nft_dispatched: u64,
    replacements_dispatched: u64,
    /// The inspection queued or in flight, `table_changes` and
    /// `nft_dispatched` when it was queued: a third party's change counted
    /// since (PK7-R1), or an application dispatched since, makes its
    /// listing of the table stale.
    inspection: Option<(u64, u64, u64)>,
    /// Other software's nftables changes seen, and their count when the
    /// inspection in flight was dispatched: a listing that predates one is
    /// no verdict of the scanner (Codex PK11B-T48).
    foreign_changes: u64,
    inspection_foreign: u64,
    /// The scanner's last findings, kept for the sources a later reading
    /// could not see whole (Codex PK11B-T45).
    scan_found: Vec<crate::offload::scan::Found>,
    /// The inspection queued or in flight serves a full reconciliation.
    inspection_full: bool,
    /// An inspection asked for while one was in flight, and whether it
    /// serves a full reconciliation: it follows the completion, whose
    /// listing may predate the change that asked (CG-R3).
    inspect_after: Option<bool>,
    /// Scopes whose settings the persistence lane is applying, with the
    /// job's sequence number; a reload forgets them, so that a completion of
    /// superseded settings only updates the manifest.
    sysctls_flight: BTreeMap<SysctlScope, (u64, SysctlJob)>,
    /// The settings last applied (or checked) per scope. A reload checks
    /// every scope again, but settings applied earlier keep their paths
    /// ready meanwhile; only new settings and failures take them out
    /// (FR-CFG-3, FR-DISC-7).
    sysctls_applied: BTreeMap<SysctlScope, SysctlJob>,
    /// Startup (installation, FR-REC-1 step 2): passes wait until the first
    /// settings of every scope completed, so that warm adoption never sees
    /// the paths of pending interfaces as not ready (FR-REC-8).
    installing: bool,
    /// IMPL-10: systemd's notification socket; none without `NOTIFY_SOCKET`
    /// and in a dry run. Shared with the heartbeat, whose keep-alives it
    /// sends only between `READY=1` and `STOPPING=1` (IMPL-12).
    notifier: Option<Arc<Mutex<sdnotify::Notifications>>>,
    /// The Probers' places in the heartbeat's epochs (IMPL-12).
    probers: crate::heartbeat::Probers,
    /// The heartbeat's coordinator, ended with the daemon.
    heartbeat: Option<crate::probe::AbortOnDrop>,
    /// A heartbeat token held while an `nft` process group is past its
    /// deadline (IMPL-12, Codex PK13-D3): acknowledged once none is.
    held_token: Option<crate::heartbeat::Token>,
    /// `daemon_started`, emitted when readiness is reached (FR-EV-1,
    /// IMPL-10), with or without systemd (Codex PK13-D7).
    started_event: Option<NewEvent>,
    /// This run's start as the run record has it (IMPL-5).
    run_started: String,
    /// The initial reconciliation attempt completed or reported a failure.
    attempted: bool,
    /// The `STATUS=` line of the latest snapshot.
    status_line: String,
    /// A notification found systemd's queue full: it is sent again then.
    notify_retry: Option<Instant>,
    /// The relinquished settings being restored (§4.6).
    relinquish: Option<u64>,
    /// The families whose local policy rules are being rewritten behind the
    /// transition guard (FR-REC-3, PK7-D16).
    guard_intent: BTreeSet<Family>,
    /// A read of the rules is due, with the rules whose deletion was
    /// answered as already done or had no answer, which it removes from the
    /// view unless it shows them (PK7-D17, PK7-D21); and the one in flight.
    rules_reread: Option<Vec<crate::netlink::msg::ObservedRule>>,
    rules_flight: Option<Vec<crate::netlink::msg::ObservedRule>>,
    /// The tables whose confirming read is due or in flight: no pass plans
    /// until a read of each succeeds (IMPL-4, PK7-D19, PK7-D21).
    confirm: BTreeSet<(Family, u32)>,
    /// The installation phase the diff follows (FR-REC-1, FR-REC-8).
    phase: reconcile::Phase,
    reload: Option<ReloadPhase>,
    reload_again: bool,
    /// A SIGHUP reload waits for the command writing its intent (a drain,
    /// an undrain, a forget): the reload's bindings would overwrite it.
    reload_deferred: bool,
    /// Operations applied since the last pass that left nothing to do,
    /// across the passes an nftables application splits.
    applied_ops: usize,
    /// An internal task ended (FR-REC-7): the daemon exits with this error.
    fatal: Option<String>,
    /// FR-REC-5: the desired generation changes with every change of the
    /// planner's input or of the configuration; the applied generation is
    /// the last desired one whose pass left nothing pending, settings
    /// included.
    desired_generation: u64,
    applied_generation: u64,
    /// The last pass computed the desired generation of the running
    /// configuration and intents: a pass that returned before (waiting for
    /// the global settings, for example) gives no generation to wait for.
    planned: bool,
    /// What the desired generation was computed from.
    last_desired: Option<(plan::Desired, Arc<nft::Table>, String)>,
    /// The rules of the last generation applied, with its number: a rule
    /// missing from them is a repair, not a rewrite (FR-REC-3, PK7-R7).
    applied_rules: Option<(u64, BTreeSet<plan::Rule>)>,
    bus: Bus,
    /// Events of the current step, emitted in order once it ends.
    pending_events: Vec<NewEvent>,
    status: watch::Sender<Arc<Status>>,
    status_dirty: bool,
    started: std::time::SystemTime,
    /// Artifacts a third party removed, by kind and name, each reported as
    /// repaired once a pass leaves nothing to do (FR-COEX-3, E7).
    repairs: Vec<(RepairedKind, Removed)>,
    /// The totals of FR-MET-2, shared with the metrics' scrape.
    totals: Arc<Mutex<crate::metrics::Totals>>,
    /// The API listener manager; none in a dry run.
    api: Option<crate::api::Api>,
    /// The notification settings the notifiers follow (reloads change them).
    notify_config: watch::Sender<Arc<config::Notify>>,
    /// Stops the email notifier after its flush; it answers on the sender
    /// it receives.
    mail: Option<tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>>,
    /// FR-MAIL-5: the outages, decided here and told to the email notifier.
    outages: crate::outage::Tracker<PathKey>,
    /// What the email notifier shows (FR-MAIL-3, FR-MAIL-5): read into the
    /// status and its findings after each step.
    mail_status: Option<watch::Receiver<crate::mail::MailStatus>>,
    mail_shown: crate::mail::MailStatus,
    mail_findings: Vec<Finding>,
    /// The hooks notifier's resolution of `hook_user` (FR-HOOK-3): why no
    /// hook runs while it resolves to UID 0 or GID 0.
    hook_user: Option<watch::Receiver<Option<String>>>,
    hook_findings: Vec<Finding>,
    /// FR-EV-4: `detection_changed` and `offload_changed` damped before
    /// the log and the bus.
    damper: crate::damp::Damper,
    /// The incidents whose `detection_changed` the publications derive.
    detections: crate::incident::Incidents,
    /// The findings `offload_changed` last reported, by code and object,
    /// with their severity (FR-EV-2) and substance (FR-EV-1's material
    /// change).
    offload_reported: events::Substances,
    command: Option<Active>,
    clearing: Option<Clearing>,
    /// The lines whose ended portal-login window's connections are still
    /// to be swept, and the sweep in the lane (FR-KS-4).
    sweeps: crate::portal::Sweeps,
    sweeping: Option<Sweeping>,
    /// The local addresses' holders (FR-DISC-2): only the pass's discovery
    /// updates them, every discovery reads them.
    holders: discover::Holders,
    /// Keys whose clear did not complete: retried at the next full
    /// reconciliation or by a repeated `forget uplink` (FR-MARK-4).
    clear_failed: BTreeSet<String>,
    receipts: VecDeque<Receipt>,
    resetting: Option<Resetting>,
    /// UDP recovery's failed paths (FR-UDP-1), the evaluation in flight,
    /// and FR-UDP-5's `udp_unlabelled_flows` findings.
    recovery: crate::recovery::Scheduler,
    recovering: Option<Recovering>,
    unlabelled: Vec<Finding>,
    /// FR-UDP-5's `udp_undeclared_flows` findings (as amended).
    undeclared: Vec<Finding>,
    /// The listing of iptables-nft's raw tables in flight (FR-UDP-5).
    sip_flight: Option<u64>,
    /// FR-KS-13's lines (design note 10 D13): per not-connecting overlay,
    /// the last lookup of its transport; the lookup in flight, with the
    /// applied generation it was queued at.
    transport_lines: BTreeMap<String, TransportLine>,
    transport_flight: Option<(u64, crate::overlay::track::NotConnecting, u64, crate::flows::Cancel)>,
    layout: Layout,
    scope: Scope,
    /// The devices the configuration's uplinks and downlinks match in the
    /// view (FR-DISC-1), identified again at every link change and
    /// resynchronisation before anything reads it (Fable PK12-F2), and at a
    /// reload.
    identification: crate::identify::Identification,
    /// The blocks a device matched since the daemon started (FR-API-6).
    identity_seen: BTreeSet<(crate::identify::Block, crate::config::Identity)>,
    /// The identification's conflicts and hints, as status findings.
    identity_findings: Vec<Finding>,
    /// FR-DISC-3's cold-start diagnostic, `gateway_hidden_by_vpn`.
    gateway_findings: Vec<Finding>,
    /// Paths whose uplink newly matched a device (a first match at
    /// runtime, or another device): not ready (`route_install_failed`) until
    /// the table applied names the device (FR-FW-5, Fable PK12-F6) and no
    /// offload object the kernel may hold keeps the device that had its
    /// name hooked under it (FR-DISC-1, AS-82: [`hooked_elsewhere`]); in
    /// managed mode only (FR-FW-2).
    identity_pending: BTreeSet<PathKey>,
    /// The identification's names owed to the manifest (FR-DISC-1,
    /// PK12-D20), and those the persist lane is writing: kept until written,
    /// retried with a backoff; the settings of a rename's new name wait for
    /// them (Codex PK12A-C5, Fable PK12A-F2).
    names_owed: Names,
    names_flight: Option<(u64, Names)>,
    names_retry: Option<Retry>,
    protocol: u8,
    /// The Reconciler's inbox, and its mutation socket's port id, which
    /// attributes PolyWAN's own changes (FR-COEX-3).
    reconciler: mpsc::Sender<reconcile::Request>,
    own_port: u32,
    /// The Observer's inbox: dumps, re-reads, and the fence of the
    /// Reconciler's completions (design note 7 D2).
    observer: mpsc::Sender<observer::Request>,
    /// The batch the Reconciler is executing; no pass plans while one is
    /// in flight.
    batch_flight: Option<u64>,
    /// The tables of the re-read in flight, and whether a full
    /// resynchronisation is; another overrun while one is in flight asks
    /// for one more.
    reread_flight: Option<BTreeSet<(Family, u32)>>,
    /// Table re-reads sent so far.
    rereads_sent: u64,
    resync_flight: bool,
    resync_again: bool,
    /// Resynchronisations sent and completed, so that a resume waits for one
    /// sent after it (PK12-D9).
    resyncs_sent: u64,
    resyncs_done: u64,
    /// The suspend offset last accepted ([`crate::clock`]), the next check
    /// (at least once per second, FR-PROBE-4), and the resume in progress:
    /// no round starts until a resynchronisation sent after it has been
    /// applied and discovery has run on it (PK12-D9, D16).
    suspend_epoch: i64,
    /// The offset the last check read.
    suspend_checked: i64,
    next_suspend_check: Instant,
    resume: Option<Resume>,
    resume_pending: ResumePending,
    system: System,
    state_dir: StateDir,
    manifest: Manifest,
    paths: BTreeMap<PathKey, PathRuntime>,
    active: BTreeMap<Family, BTreeSet<UplinkId>>,
    /// Every selection's outcome per family (§4.4, FR-SEL-5).
    selected: BTreeMap<(Number, Family), select::Selected>,
    drained: BTreeSet<UplinkId>,
    route_failed: BTreeMap<PathKey, (String, RouteFailure)>,
    /// Offload's runtime (design note 11 D5 to D7): off, inactive and
    /// suspended are its states.
    offload: crate::offload::Runtime,
    /// A reload committed whose generation is not applied yet: its
    /// retirement follows (FR-OFL-5).
    offload_reload: bool,
    /// Other senders' rtnetlink messages that could not be decoded
    /// (security review 11a 3b1, I1).
    undecodable: u64,
    /// A retirement just completed: the next pass that finds the nftables
    /// lane free goes before the next retirement, so that one waiting
    /// application of PolyWAN's dispatches first and retirements never
    /// hold the lane back to back (FR-OFL-5, night decision 25; security
    /// M1 of 3b1).
    retire_yield: bool,
    /// Routing notifications were lost, or a dump was interrupted: owed
    /// until a resynchronisation's dump completes uninterrupted (FR-OFL-9's
    /// `offload_resync`, Codex PK11A-R17).
    routing_resync_owed: bool,
    /// The neighbour subscription lost notifications and its dump has not
    /// arrived yet (FR-OFL-9's `offload_resync`).
    neigh_resync: bool,
    /// The table of the configuration and the observed snapshot (FR-FW-5).
    nft_table: Arc<nft::Table>,
    /// That table's inputs from the observed system.
    nft_inputs: TableInputs,
    /// Each uplink's local networks by family, derived in every pass while
    /// the kill switch is on (FR-KS-12), with what they leave out.
    local: BTreeMap<(UplinkId, Family), crate::localnet::Local>,
    /// What each declared overlay routed when last routing any (IMPL-5's
    /// overlay record), and its files' `AllowedIPs`: the cut of an overlay
    /// that routes nothing (FR-KS-12); whether the record waits to be
    /// written, is being written, or waits after a failed write.
    overlay_record: state::OverlayRecord,
    overlay_record_owed: bool,
    overlay_record_flight: bool,
    overlay_record_retry: Option<std::time::Instant>,
    /// The declared overlays routing something now: the others are down
    /// for the record's texts (FR-KS-12).
    overlays_routing: BTreeSet<String>,
    overlay_allowed: BTreeMap<String, Vec<ipnet::IpNet>>,
    /// The overlays (design note 9): their derivation in every pass, the
    /// WireGuard reads, and what lasts across passes.
    overlays: crate::overlay::track::Tracker,
    /// The VPN default (FR-ROUTE-9): what it published and copies.
    vpn: crate::vpn::Tracker,
    /// FR-ROUTE-9's and FR-ROUTE-10's findings over the observed rules and
    /// routes, from every pass (design note 9 D8).
    route_findings: Vec<Finding>,
    /// FR-ROUTE-10's sockets (design note 9 D9): their findings, the read
    /// in flight, and whether one is owed.
    socket_findings: Vec<Finding>,
    /// What NetworkManager shows (design note 9 D14), and the reader's
    /// request channel.
    managers: crate::managers::View,
    managers_reader: Option<crate::managers::Reader>,
    /// Devices whose managers' evidence predates their incarnation: the
    /// read generation that must be reached first (Codex PK12C-C12).
    managers_stale: BTreeMap<String, u64>,
    /// FR-KS-13's findings.
    connect_findings: Vec<Finding>,
    /// FR-PORTAL-3's `portal_detected` and FR-COEX-5's
    /// `provider_resolver_unpinned`, from the managers' view.
    manager_findings: Vec<Finding>,
    /// The groups task (FR-GRP-1, design note 14 D2) and its last
    /// snapshot, with the findings derived from it.
    groups: Option<crate::groups::runtime::Handle>,
    groups_view: crate::groups::runtime::Snapshot,
    /// The sequence of the reloads sent to the groups task, whose
    /// handshake checks confirm them (FR-GRP-2).
    groups_seq: u64,
    group_findings: Vec<Finding>,
    /// Whether the traffic-control reading may call `bpf()` (F1, FW11).
    tc_gate: crate::groups::tcx::Gate,
    /// The WireGuard servers given by name (FR-KS-9), the read in flight,
    /// and their findings.
    endpoint_names: Vec<crate::endpoints::Named>,
    endpoints_flight: Option<u64>,
    endpoint_findings: Vec<Finding>,
    /// tailscaled's state (design note 9 D15): the read in flight, the
    /// next one, the finding.
    tailscale: crate::tailscale::Watch,
    tailscale_flight: Option<u64>,
    next_tailscale: Instant,
    tailscale_findings: Vec<Finding>,
    sockets_flight: Option<u64>,
    sockets_due: bool,
    /// FR-KS-6's deletion of cached IPv6 exceptions: owed at startup, at a
    /// reload and at each full reconciliation while the kill switch is on.
    exceptions_flight: Option<u64>,
    exceptions_due: bool,
    /// The sweep's scope, and whether every tail was in place, at the last
    /// pass.
    exceptions_scope: crate::exceptions::Scope,
    tail_complete: bool,
    /// The IPv6 rules at B + 466 (interface, table) at the last pass: a
    /// change re-arms the sweep, so that one run while the main table's
    /// rule still stood is followed by another (Codex 19h-I1).
    exceptions_bound: BTreeSet<(String, u32)>,
    /// The table last applied and the assignments it holds.
    nft_applied: Option<(Arc<nft::Table>, BTreeSet<Assignment>)>,
    /// External mode (PK10-R13, R14): the derivation the loaded table last
    /// matched, and the paths that table assigns (id, family; `None` for
    /// both); cleared by a mismatch, a missing table or a failed listing.
    external_matched: Option<(Arc<nft::Table>, Vec<external::Assigned>)>,
    /// External mode (PK10-R29): when a change of the loaded table cleared
    /// that evidence; an evaluation or a deleting reset in flight stops if
    /// no comparison matches within [`EXTERNAL_GRACE`] of it, whatever
    /// changes follow.
    external_lapsed: Option<Instant>,
    nft_listing: Option<nftctl::Listing>,
    nft_missing: bool,
    /// Configured paths that PolyWAN's table found at startup already assigns
    /// (warm adoption, FR-REC-8); `None` without such a table. The others
    /// were added while PolyWAN was stopped: like an addition by reload, they
    /// join the balancing and policy routes only after the replacement
    /// installs their assignments (FR-REC-3).
    nft_adopted: Option<BTreeSet<Assignment>>,
    /// FR-REC-5: the backoff of each failed operation (by [`op_key`]) and
    /// of the global sysctls, the nftables application and the handback.
    backoffs: BTreeMap<String, Retry>,
    /// The degraded findings' history and the overall status's
    /// transitions (FR-API-7), observed at each publication.
    incidents: status::IncidentLog,
    /// Since when the overall status is in its state (RFC 3339, UTC).
    status_since: String,
    /// The findings the State task detects itself: the degradation
    /// reasons `apply_failed`, `policy_transition`, `ownership_conflict`,
    /// `external_ruleset_missing`, `kill_switch_compromised`,
    /// `foreign_flowtable`, and the warnings `ra_observation_unavailable`,
    /// `flowtable_inspection_failed`, `ipv6_gateway_missing`; by code and
    /// object.
    conditions: Vec<Finding>,
    /// The last reload since the start (FR-API-6 `daemon`).
    last_reload: Option<status::LastReload>,
    /// Committed reloads awaiting their application, oldest first.
    reload_applying: Vec<ReloadApplication>,
    /// The number of the last committed reload ([`ReloadApplication::id`]).
    reloads_committed: u64,
    /// The committed reload `last_reload` shows; none after a rejection.
    last_reload_id: Option<u64>,
    /// How the previous run ended, as `daemon_started` reports it.
    previous_run: status::PreviousRunStatus,
    /// The start, for the uptime.
    started_at: std::time::Instant,
    ownership: BTreeMap<RepairedKind, Ownership>,
    /// Artifacts removed by a third party while immediate repairs of their
    /// kind are suspended (FR-COEX-4): re-created only by a full
    /// reconciliation.
    held_rules: Vec<crate::netlink::msg::ObservedRule>,
    /// The routes removed, as they were: a different desired route of the
    /// same table (a drain, a path going down) is a change, not a repair,
    /// and is installed (PK7-R9).
    held_routes: Vec<crate::plan::Route>,
    /// A third party changed PolyWAN's table while its kind's repairs are
    /// suspended: replaced at the next full reconciliation or trial.
    held_table: bool,
    /// Third-party changes of PolyWAN's table observed so far.
    table_changes: u64,
    /// Third-party removals observed since the start (FR-COEX-4's clean
    /// reconciliations), and the full reconciliation in progress.
    removals_seen: u64,
    full_round: Option<FullRound>,
    /// An inspection was discarded while a transaction was in flight: one
    /// more follows (design note 7 D10).
    inspect_again: bool,
    /// nftables overruns (lost notifications) so far; `overrun_due`: a
    /// replacement started after the last one is owed (no comparison can
    /// discharge it, since a lost change may be in the recorded listing);
    /// such replacements are spaced from the previous one's start
    /// (`overrun_attempt`) by `overrun_spacing`, which consecutive overruns
    /// (the last at `last_overrun`) double from 1 s to 60 s, so that one
    /// whose own notifications overflow is not repeated without end and
    /// none is postponed by later overruns (PK7-N1, PK7-R14 to R21).
    overruns: u64,
    overrun_due: bool,
    overrun_attempt: Option<Instant>,
    overrun_spacing: Duration,
    last_overrun: Option<Instant>,
    /// The kill switch's routing artifacts (design note 7 D11).
    kill_switch_kinds: BTreeSet<RuleKind>,
    /// The next pass is part of a full reconciliation: no repair is held.
    full_pass: bool,
    /// A view was built from a dump still flagged as interrupted after its
    /// retries: a full resynchronisation is due soon (§12.2).
    resync_due: bool,
    /// Sysctls to apply before the next routes and rules (FR-REC-3), by
    /// interface (`None`: every setting); a failure is retried (FR-REC-5).
    sysctls_pending: BTreeSet<SysctlScope>,
    /// Scopes a full reconciliation checks again (FR-REC-6).
    sysctls_repair: BTreeSet<SysctlScope>,
    /// Interfaces whose settings failed, and their retries, each with its
    /// own backoff (FR-REC-5). An uplink whose interface has settings
    /// pending is not ready (FR-DISC-7).
    sysctls_failed: BTreeMap<String, String>,
    sysctl_retries: BTreeMap<String, Retry>,
    /// The last prober generation: unique across paths, so that a round of
    /// a removed and re-added uplink's old prober is never taken as current.
    probe_generation: u64,
    /// The diagnostic batches started (FR-PROBE-6), numbering them.
    batches: u64,
    probe_tx: mpsc::Sender<Item>,
    boot_id: String,
    dirty: bool,
    reread: BTreeSet<(Family, u32)>,
    /// Route expiries up to this instant have been handled by a re-read;
    /// a later one, even one already past, is still due (FR-DISC-5).
    expiry_checked: std::time::Instant,
    /// Each automatic path's gateway retention (FR-DISC-3), reset with its
    /// device's incarnation.
    gateways: BTreeMap<PathKey, discover::retain::Memory>,
    last_checkpoint: Instant,
    /// When the last pass started: a retry whose time passed before it was
    /// seen by it (PK7-R4).
    last_pass: Instant,
}

const RECEIVE_BUFFER: usize = 4 << 20;

/// PolyWAN's own failures that end at a full reconciliation finding the
/// table consistent (FR-OFL-9).
const OWN_FAILURES: [Code; 2] = [Code::OffloadRetirementFailed, Code::OffloadInstallFailed];

/// Delay of the full resynchronisation that follows a dump still flagged as
/// interrupted after its retries; it also bounds how often a kernel that
/// keeps interrupting dumps makes the daemon resynchronise.
const RESYNC_AFTER_INTERRUPTED: Duration = Duration::from_secs(1);

/// When a notification that found systemd's queue full is sent again.
const NOTIFY_RETRY: Duration = Duration::from_millis(200);

/// The wait before a failed write of the overlay record is tried again
/// (PK9-R21).
const RECORD_RETRY: Duration = Duration::from_secs(30);

fn now_ms() -> u64 {
    state::boottime_ms().unwrap_or(0)
}

/// The scope a desired setting is applied in.
fn sysctl_scope(s: &sysctl::Setting) -> SysctlScope {
    match &s.interface {
        Some(i) => SysctlScope::Interface(i.clone()),
        None => SysctlScope::Global,
    }
}

fn state_name(s: health::State) -> &'static str {
    HealthState::from(s).as_str()
}

/// `path_state_changed` (FR-EV-1, FR-HEALTH-4), with the path's link state
/// before and after and the failed route installation behind a
/// `route_install_failed` readiness.
fn path_event(
    uplink: &str,
    family: Family,
    t: health::Transition,
    link: LinkChange,
    failure: Option<RouteFailure>,
) -> NewEvent {
    let (from, to) = (state_name(t.from), state_name(t.to));
    NewEvent::new(
        EventBody::PathStateChanged {
            old: t.from.into(),
            new: t.to.into(),
            reason: t.reason.into(),
            link,
            failure,
        },
        format!("uplink {uplink} {family}: {from} -> {to} ({})", t.reason),
    )
    .path(uplink, family)
}

/// A link state as a log and message phrase.
fn link_text(l: &LinkState) -> String {
    let ready = match l.reason {
        _ if l.ready => "ready".to_owned(),
        Some(r) => format!("not ready ({})", r.as_str()),
        None => "not ready".to_owned(),
    };
    let carrier = match l.carrier {
        Some(true) => "carrier",
        Some(false) => "no carrier",
        None => "no device",
    };
    match l.ifindex {
        Some(i) => format!("{ready}, {carrier}, ifindex {i}"),
        None => format!("{ready}, {carrier}"),
    }
}

/// `path_link_changed` (FR-EV-1, FR-DISC-5): without a health transition.
fn link_event(uplink: &str, family: Family, old: LinkState, new: LinkState, failure: Option<RouteFailure>) -> NewEvent {
    let message = format!("uplink {uplink} {family}: {} -> {}", link_text(&old), link_text(&new));
    NewEvent::new(EventBody::PathLinkChanged { old, new, failure }, message).path(uplink, family)
}

/// `path_address_changed`: the source and the local addresses (E8: the
/// source last observed on a ready path).
fn address_event(
    uplink: &str,
    family: Family,
    old: (Option<std::net::IpAddr>, &BTreeSet<std::net::IpAddr>),
    new: (Option<std::net::IpAddr>, &BTreeSet<std::net::IpAddr>),
) -> NewEvent {
    let text = |a: Option<std::net::IpAddr>| a.map_or_else(|| "none".to_owned(), |a| a.to_string());
    let list = |s: &BTreeSet<std::net::IpAddr>| s.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut message = format!("uplink {uplink} {family}: source {} -> {}", text(old.0), text(new.0));
    if old.1 != new.1 {
        message += &format!(
            ", local addresses [{}] -> [{}]",
            list(old.1).join(", "),
            list(new.1).join(", ")
        );
    }
    NewEvent::new(
        EventBody::PathAddressChanged {
            old: old.0.map(|a| a.to_string()),
            new: new.0.map(|a| a.to_string()),
            local_addresses: AddressesChange {
                old: list(old.1),
                new: list(new.1),
            },
        },
        message,
    )
    .path(uplink, family)
}

/// `path_gateway_changed` (`null` for device-only).
fn gateway_event(
    uplink: &str,
    family: Family,
    old: Option<std::net::IpAddr>,
    new: Option<std::net::IpAddr>,
) -> NewEvent {
    let text = |a: Option<std::net::IpAddr>| a.map_or_else(|| "device-only".to_owned(), |a| a.to_string());
    let value = |a: Option<std::net::IpAddr>| a.map(|a| a.to_string());
    NewEvent::new(
        EventBody::PathGatewayChanged {
            old: value(old),
            new: value(new),
            reason: None,
        },
        format!("uplink {uplink} {family}: gateway {} -> {}", text(old), text(new)),
    )
    .path(uplink, family)
}

/// `path_gateway_changed` at a start or an end of gateway retention
/// (FR-DISC-3, FR-EV-1), also when the address stays the same.
fn retention_event(uplink: &str, family: Family, edge: &discover::retain::Edge) -> NewEvent {
    use discover::retain::Edge;
    let text = |a: Option<std::net::IpAddr>| a.map_or_else(|| "none".to_owned(), |a| a.to_string());
    let (old, new, message) = match edge {
        Edge::Started { old, new, vpn } => (
            *old,
            Some(*new),
            format!(
                "uplink {uplink} {family}: gateway {} -> {new}, retained: no default route through the line while the VPN {vpn} provides one",
                text(*old)
            ),
        ),
        Edge::Ended { old, new } => (
            Some(*old),
            *new,
            format!(
                "uplink {uplink} {family}: gateway {old} -> {}, retention ended",
                text(*new)
            ),
        ),
    };
    NewEvent::new(
        EventBody::PathGatewayChanged {
            old: old.map(|a| a.to_string()),
            new: new.map(|a| a.to_string()),
            reason: Some(crate::doc::GatewayReason::GatewayRetained),
        },
        message,
    )
    .path(uplink, family)
}

/// `udp_unlabelled_flows`'s texts (FR-UDP-5; to the owner, T2).
/// A removed uplink's flows are reset without naming it (its name is
/// no longer configured; the reserved ids are covered, PK10-F6).
fn unlabelled_texts(uplink: &str, configured: bool, family: Family, n: u64) -> (String, String) {
    let command = if configured {
        format!("polywan reset-udp-flows {uplink}")
    } else {
        "polywan reset-udp-flows".to_owned()
    };
    (
        format!(
            "{n} UDP flows on the failed line {uplink} ({}) started before PolyWAN's labels and cannot be moved",
            family.key()
        ),
        format!(
            "Run {command} to end them once; their next packet then starts a new flow that PolyWAN classifies and can move. Why: these flows began before PolyWAN's label rules were in place (before PolyWAN started, or before UDP recovery was turned on), so PolyWAN cannot tell which lines they may use and leaves them on the failed line."
        ),
    )
}

/// `udp_undeclared_flows`'s texts (FR-UDP-5 as amended; to the owner):
/// `from`, the interfaces with their counts, by name.
fn undeclared_texts(uplink: &str, family: Family, from: &[(String, u64)]) -> (String, String) {
    let n: u64 = from.iter().map(|(_, n)| n).sum();
    let list = |v: Vec<String>| match v.as_slice() {
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
        [] => String::new(),
    };
    let names = list(from.iter().map(|(i, _)| i.clone()).collect());
    // Each interface's count when there are several (PK11B-T26).
    let counted = if from.len() == 1 {
        names.clone()
    } else {
        list(from.iter().map(|(i, k)| format!("{i} ({k})")).collect())
    };
    let (it, each) = if from.len() == 1 {
        ("it is not a downlink", "")
    } else {
        ("they are not downlinks", "each ")
    };
    (
        format!(
            "{n} UDP flows from {counted} stay on the failed line {uplink} ({}): {it}",
            family.key()
        ),
        format!(
            "Declare {names} {each}as a [[downlink]] so that UDP recovery moves their flows to a working line when a line fails; until then these flows stay on the failed line until they end. Why: PolyWAN routes the traffic of interfaces that are not downlinks (such as a container engine's or a hypervisor's bridge) but records which lines a flow may use only for downlinks, and moves only flows it has recorded."
        ),
    )
}

/// `forget uplink`'s answer (FR-API-3): `released` with the cleared count,
/// or `incomplete` with the reason while its clear is pending (FR-MARK-4).
fn uplink_forget(key: &str, number: u8, reason: Option<String>, cleared: Option<u64>) -> ForgetAnswer {
    ForgetAnswer {
        result: if reason.is_some() {
            ForgetResult::Incomplete
        } else {
            ForgetResult::Released
        },
        kind: config::BindingKind::Uplink,
        name: key.to_owned(),
        number: number.into(),
        reason,
        cleared,
        sockets_left: None,
    }
}

/// [`uplink_forget`]'s `incomplete` answer, logged.
fn forget_incomplete(key: &str, number: u8, reason: String, cleared: Option<u64>) -> Answer {
    let a = uplink_forget(key, number, Some(reason), cleared);
    info!(name = %a.name, number = a.number, reason = a.reason.as_deref().unwrap_or(""), "forget: incomplete");
    Answer::json(StatusCode::OK, &a)
}

/// The answer of a reset (FR-UDP-6): the counts over every uplink, and a
/// dry run's candidates per uplink.
/// The interfaces a nexthop object routes through (a group's members'), for
/// the reset's direction test (PK10-R4); empty when any of them is unknown,
/// a blackhole or a bridge's.
fn nexthop_interfaces(
    all: &BTreeMap<u32, crate::netlink::nexthop::NexthopMessage>,
    n: &crate::netlink::nexthop::NexthopMessage,
) -> Vec<u32> {
    let single = |n: &crate::netlink::nexthop::NexthopMessage| n.ifindex.filter(|_| !n.blackhole && !n.fdb);
    let interfaces: Option<Vec<u32>> = if n.group.is_empty() {
        single(n).map(|i| vec![i])
    } else {
        n.group.iter().map(|m| all.get(m).and_then(single)).collect()
    };
    interfaces.unwrap_or_default()
}

fn reset_answer(dry_run: bool, done: &crate::flows::Reset) -> crate::doc::answer::ResetAnswer {
    use crate::doc::answer::{ResetAnswer, UdpFlow, UplinkResetAnswer};
    use crate::netlink::conntrack::Ports;
    let mut counts = ResetCounts::default();
    let uplinks = done
        .uplinks
        .iter()
        .map(|u| {
            counts.add(&u.counts);
            let candidates = dry_run.then(|| {
                u.listed
                    .iter()
                    .map(|t| {
                        let (source_port, destination_port) = match t.ports {
                            Ports::Ports { src, dst } => (src, dst),
                            _ => (0, 0),
                        };
                        UdpFlow {
                            source: t.src,
                            source_port,
                            destination: t.dst,
                            destination_port,
                        }
                    })
                    .collect()
            });
            UplinkResetAnswer {
                uplink: u.uplink.clone(),
                counts: u.counts.clone(),
                candidates,
                not_listed: dry_run.then(|| u.counts.selected.saturating_sub(u.listed.len() as u64)),
            }
        })
        .collect();
    ResetAnswer {
        dry_run,
        counts,
        uplinks,
        // A5: a reset that stopped partway reports its counts so far.
        stopped: done.error.clone(),
    }
}

/// The kind of a failed step (FR-REC-5).
fn step_kind(kind: FailureKind) -> StepKind {
    match kind {
        FailureKind::Route => StepKind::Route,
        FailureKind::Rule => StepKind::Rule,
        FailureKind::Nftables => StepKind::Nftables,
        FailureKind::Sysctl => StepKind::Sysctl,
        FailureKind::Systemd => StepKind::Systemd,
    }
}

/// `apply_failed` (FR-REC-5): the operation, its kind, the errno and the
/// extended acknowledgement or, `null`, the statement that the kernel gave
/// none (PLAT-1), nothing else of the diagnostic; an operation event
/// naming the code `apply_failed` (FR-EV-1).
fn failure_event(op: &str, kind: FailureKind, errno: Option<i32>, extack: Option<&str>) -> NewEvent {
    let mut message = format!("{op} failed");
    if let Some(e) = errno {
        message += &format!(" (errno {e})");
    }
    match extack {
        Some(x) => message += &format!(": {x}"),
        None if kind != FailureKind::Systemd => message += "; the kernel gave no extended acknowledgement",
        None => {}
    }
    let body = EventBody::ApplyFailed {
        kind: step_kind(kind),
        operation: op.to_owned(),
        errno,
        extack: extack.map(str::to_owned),
    };
    // The step's object: the artifact of its kind (FR-EV-1).
    NewEvent::new(body, message)
        .object(Object::new(ObjectKind::Artifact, kind.as_str()))
        .code(Code::ApplyFailed, Vec::new())
}

/// `run`: startup (FR-REC-1, FR-REC-8, IMPL-6) and the event loop.
pub async fn run(opts: Options) -> Result<()> {
    let checked = config::load(&opts.config).map_err(|e| ConfigRefused(e.to_string()))?;
    // FR-CFG-8: the warnings of the file, in the startup log.
    for w in &checked.warnings {
        log_finding(w);
    }
    // FR-CFG-5: nothing configured runs before its ownership is verified;
    // FR-HOOK-3: no subprocess may inherit a descriptor of ours.
    let inherited = crate::subprocess::inherited_descriptors();
    let runnable = checks::runnable(&opts.config, &checked.config, &inherited);
    if runnable.refused.has_errors() {
        return Err(ConfigRefused(runnable.refused.errors().join("\n")).into());
    }
    if !runnable.failed.is_empty() {
        bail!("{}", runnable.failed.join("\n"));
    }
    if !inherited.is_empty() {
        warn!(
            ?inherited,
            "descriptors inherited without close-on-exec: hooks and sendmail stay refused while they are open"
        );
    }
    let mut findings = checks::kernel(&crate::test_hooks::osrelease());
    findings.extend(checks::offload_kernel(
        checked.config.routing.flow_offload,
        checked.config.firewall.mode == FirewallMode::Managed && !checked.config.host_mode(),
        crate::offload::kernel::Release::running().as_ref(),
    ));
    if checked.config.firewall.mode == FirewallMode::Managed {
        let v = nftctl::run(&checked.config.firewall.nft_path, &["--version"], None)
            .await
            .unwrap_or_default();
        findings.extend(checks::nftables(&v));
    }
    report(&findings)?;

    let _lock = if opts.dry_run {
        None
    } else {
        // Shared with the email state's writer, which holds it until its
        // thread ends (Codex PK13B-C12).
        Some(Arc::new(
            InstanceLock::acquire(&opts.lock).with_context(|| format!("instance lock {}", opts.lock.display()))?,
        ))
    };
    let state_dir = if opts.dry_run {
        StateDir {
            path: checked.config.state_dir.clone(),
        }
    } else {
        StateDir::open(&checked.config.state_dir).context("state directory")?
    };
    // IMPL-12: the previous run's end, then this run recorded `running`,
    // before anything later can fail (design note 13 D7).
    let run_started = events::now_rfc3339();
    let previous_end = if opts.dry_run {
        (crate::doc::PreviousRun::Unknown, None)
    } else {
        // The runtime record of this run's state directory (IMPL-5),
        // published with the run record, so that `remove-offload` completes
        // this run's record even when the start fails next (Codex
        // PK13A-C2).
        // A record that cannot be written is removed, so that check-config
        // never compares with an earlier run's directory.
        let runtime_dir = state::runtime_dir(&opts.lock);
        if let Err(e) = state::write_state_dir_record(runtime_dir, &checked.config.state_dir) {
            let removed = state::remove_state_dir_record(runtime_dir);
            warn!(
                "{e}: online check-config cannot compare state_dir with this run's{}",
                removed
                    .err()
                    .map(|e| format!(" (and the earlier record is still there: {e})"))
                    .unwrap_or_default()
            );
        }
        crate::runrecord::start(&state_dir, &state::boot_id().unwrap_or_default(), &run_started)
    };
    // IMPL-6: the manifest is classified before anything else of the state
    // directory is used (the run record aside, which IMPL-12 writes first); one this release does not recognise is never
    // interpreted, adopted, rewritten or removed, `--reset-state`
    // included.
    let manifest = state_dir.manifest().map_err(|e| unrecognised(&e))?;
    // FR-KS-10, IMPL-5: the window record, before the manifest's first
    // write creates it.
    let window_record = if opts.dry_run {
        Ok(None)
    } else {
        match state_dir.window() {
            Ok(Data::Found(w)) => Ok(Some(w)),
            Ok(Data::Missing) => Ok(None),
            // IMPL-5: one log line naming it; it then counts as missing
            // (`bootstrap_record_missing`).
            Ok(Data::Discarded { error, .. }) => {
                info!("window record discarded: {error}");
                Err(error.to_string())
            }
            Err(error) => Err(error.to_string()),
        }
    };
    // FR-KS-12, IMPL-5: what the overlays routed when last present.
    let overlay_record = if opts.dry_run {
        state::OverlayRecord::default()
    } else {
        match state_dir.overlays() {
            Ok(Data::Found(o)) => o,
            Ok(Data::Missing) => state::OverlayRecord::default(),
            Ok(Data::Discarded { error, .. }) | Err(error) => {
                warn!("the overlay record is not used: {error}");
                state::OverlayRecord::default()
            }
        }
    };
    let manifest_existed = manifest.is_some();
    if opts.reset_state && !opts.dry_run {
        state_dir.reset().context("--reset-state")?;
        // FR-DISC-2: the local addresses' holders start afresh too.
        state::file::remove(&state::runtime_dir(&opts.lock).join(discover::HOLDERS_RECORD)).context("--reset-state")?;
    }
    // FR-MARK-4: recorded keys get their numbers back.
    let recorded = manifest.as_ref().map(|m| m.bindings.clone()).unwrap_or_default();
    let config_warnings = checked.warnings;
    let cfg = config::resolve(Arc::new(checked.config), &recorded)
        .map_err(|e| ConfigRefused(config::refusal_text(&opts.config, &e)))?;
    if let Some(conflict) = manifest.as_ref().and_then(|m| m.check(&cfg)) {
        return Err(ConfigRefused(format!("{} {conflict}", Code::ManifestConflict.as_str())).into());
    }
    // IMPL-6: a corrupt drain state refuses startup before any mutation
    // (`--reset-state` discards it), one of another format is discarded;
    // FR-SEL-3: the intent of uplinks no longer configured is dropped
    // durably before routing changes.
    let (mut drain, mut rewrite_drain) = match state_dir.drain() {
        Ok(Data::Found(d)) => (d, false),
        Ok(Data::Missing) => (state::DrainState::default(), false),
        Ok(Data::Discarded { error: e, body }) => {
            let names = state::DrainState::names_in(&body);
            let were = if names.is_empty() {
                String::new()
            } else {
                format!(" ({} were drained)", names.join(", "))
            };
            warn!("drain state discarded: {e}; every uplink starts undrained{were}");
            (state::DrainState::default(), true)
        }
        Err(e) => bail!("drain state: {e} (`run --reset-state` discards it)"),
    };
    let recorded = drain.drained.len();
    drain.drained.retain(|n| cfg.uplinks.iter().any(|u| u.name == *n));
    rewrite_drain |= drain.drained.len() != recorded;
    let drained = cfg
        .uplinks
        .iter()
        .filter(|u| drain.drained.contains(&u.name))
        .map(|u| u.id)
        .collect();

    // Subscribe before the first dump; notifications received meanwhile
    // stay queued and are applied after it (§12.2).
    let subscription = Subscription::new(&groups::ALL, crate::test_hooks::receive_buffer(RECEIVE_BUFFER))
        .context("netlink subscription")?;
    let nftables = crate::netlink::nftables::Subscription::new(RECEIVE_BUFFER).context("nftables subscription")?;
    let client = Client::new().context("netlink socket")?;
    let own_port = client.port();
    let dumper = Client::new().context("netlink socket")?;
    let layout = Layout::of(&cfg);
    let mut scope = Scope::of(&cfg);
    let observer::View {
        mut system,
        mut interrupted,
    } = observer::full(&dumper, &scope)
        .await
        .map_err(|e| anyhow::anyhow!("initial dump: {e}"))?;
    // Design note 9: the WireGuard devices are read before the first pass,
    // whose table then carries their transports (CG-F2).
    let (mut devices, mut peers) = crate::overlay::read_devices(&cfg, &system).await;
    let mut derived = crate::overlay::derive(&cfg, &system, &devices);
    crate::overlay::mark_waiting(&mut derived, &peers, &BTreeSet::new());
    // tailscaled installs its rules milliseconds after its tun device: one
    // more look before refusing a tun device as another VPN's (FR-CFG-16).
    if derived.iter().any(crate::overlay::Overlay::maybe_starting) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Its routes may have come meanwhile too (PK9-R2).
        let again = observer::full(&dumper, &scope)
            .await
            .map_err(|e| anyhow::anyhow!("initial dump: {e}"))?;
        (system, interrupted) = (again.system, again.interrupted);
        // The WireGuard devices read again against this snapshot: one may
        // have appeared, or been recreated, meanwhile (FR-ROUTE-7).
        (devices, peers) = crate::overlay::read_devices(&cfg, &system).await;
        derived = crate::overlay::derive(&cfg, &system, &devices);
        crate::overlay::mark_waiting(&mut derived, &peers, &BTreeSet::new());
    }

    // The State's scope follows the uplinks' indexes from the start (the
    // dump resolved only its own copy, PK9-R4).
    scope.resolve(&system.links);
    // FR-DISC-1: the devices the configuration identifies, the manifest's
    // last names read for the hints only.
    let none = BTreeMap::new();
    let last_names = manifest.as_ref().map_or(&none, |m| &m.last_names);
    let identification = crate::identify::identify_in(&cfg, &system, last_names);
    // FR-CT-2 compares the devices below the configured interfaces too,
    // a PPPoE line's as identified now (night decision 26).
    let below = {
        let ppp = ppp_once(&cfg, &identification, &system, state::runtime_dir(&opts.lock)).await;
        checks::below_configured(&cfg, &identification, &ppp.inputs(&system.links, &system.bridge_vlans))
    };
    let (mut findings, ..) = system_findings(&system, &cfg, &identification, &below).await;
    findings.extend(checks::identification(&cfg, &identification));
    // FR-CFG-16, FR-ROUTE-7: the overlays as the system shows them.
    findings.extend(crate::overlay::checks(
        &cfg,
        &identification,
        &system,
        &derived,
        true,
        false,
    ));
    // FR-KS-9's servers given by name: the runtime reader's first read
    // (`read_endpoints`) warns.
    // FR-KS-1, FR-KS-6: startup continues.
    findings.extend(detect::unmanaged_egress(&cfg, &identification, &system));
    findings.extend(detect::kill_switch_families(&cfg, &identification, &system, false));
    report(&findings)?;
    // IMPL-6: without a manifest, PolyWAN objects are never adopted: the
    // numbers they encode cannot be bound to keys.
    let mut manifest = match manifest {
        Some(m) => m,
        None => {
            let orphans = orphaned(&system, layout, &cfg).await;
            if orphans.has_errors() {
                return Err(ConfigRefused(orphans.errors().join("\n")).into());
            }
            Manifest::new(&cfg)
        }
    };
    // FR-GRP-1, Availability: the child's test before any bpf() call of
    // the daemon (F1) and before any mutation; a missing feature with
    // terminal policies on a slice exits with 78, a transient failure with
    // 1.
    let group_check = if opts.dry_run {
        None
    } else {
        let c = crate::groups::check::check(&cfg, crate::groups::runtime::Invocation::Startup).await;
        match c.startup_refusal() {
            Some(crate::groups::check::Refusal::Missing(m)) => {
                return Err(ConfigRefused(format!("{} {m}", Code::GroupsUnavailable.as_str())).into());
            }
            Some(crate::groups::check::Refusal::Transient(m)) => bail!("{} {m}", Code::GroupsUnavailable.as_str()),
            None => {}
        }
        // FR-CFG-15, FR-GRP-2: what the system manager shows of the unit
        // groups; its errors refuse the configuration (78).
        let refused: Vec<String> = c
            .online
            .iter()
            .filter(|d| d.is_error())
            .map(|d| format!("{} {d}", d.code.as_str()))
            .collect();
        if !refused.is_empty() {
            return Err(ConfigRefused(refused.join("; ")).into());
        }
        for d in c.online.iter().filter(|d| !d.is_error()) {
            log_finding(d);
        }
        Some(c)
    };

    // The State's inbox (design note 7 D2), and the Observer's and the
    // Reconciler's.
    let (inbox_tx, inbox) = mpsc::channel(crate::inbox::CAPACITY);
    let (observer_tx, observer_rx) = mpsc::channel(64);
    let (reconciler_tx, reconciler_rx) = mpsc::channel(64);
    let mut offload_left = false;
    if !opts.dry_run {
        // IMPL-7, FR-OFL-9: offload objects and windows left by a crash end
        // before any other mutation (FR-PORTAL-2); then this run's removal
        // is prepared for `remove-offload`.
        offload_left = !start_offload(&cfg, state::runtime_dir(&opts.lock)).await;
        end_windows(&cfg, layout, &system, &client).await;
        if rewrite_drain {
            state_dir.write_drain(&drain).context("writing the drain state")?;
        }
        // Write-ahead (IMPL-5, FR-REC-1 step 1): before any mutation; with
        // the names the devices identified by permanent address have now
        // (FR-DISC-1).
        manifest
            .bind(&cfg)
            .map_err(|e| anyhow::anyhow!("binding the configuration: {e}"))?;
        manifest
            .last_names
            .extend(identification.last_names().map(|(m, n)| (m, n.to_owned())));
        state_dir.write_manifest(&manifest).context("writing the manifest")?;
    }
    let io = Io::start().context("starting the I/O thread")?;
    let (lanes, lane_handles) = Lanes::start(&io, state_dir.clone(), manifest.clone(), inbox_tx.clone());
    // The managers' reader (design note 9 D14): never awaited before the
    // first pass or readiness.
    let managers_reader = (!opts.dry_run).then(|| crate::managers::spawn(io.handle(), inbox_tx.clone()));
    // The groups task (design note 14 D2): also without groups, so that the
    // pins of an earlier configuration are removed.
    let groups_task = group_check.as_ref().map(|c| {
        crate::groups::runtime::spawn(
            io.handle(),
            crate::groups::runtime::Real::new(cfg.routing.fwmark_mask, state::runtime_dir(&opts.lock)),
            c.setup.clone(),
            inbox_tx.clone(),
            Item::Groups,
        )
    });
    // FR-GRP-1: with terminal policies on a slice, startup waits up to 30 s
    // for the system manager (at a cold boot it may not have joined the bus
    // yet); otherwise it connects in the background.
    if let (Some(h), Some(c)) = (&groups_task, &group_check)
        && !c.terminal_slices.is_empty()
        && c.setup.has_units()
        && !c.setup.bus_missing
        && c.setup.available()
        && h.connected_within(Duration::from_secs(30)).await != Some(crate::groups::manager::Link::Connected)
    {
        bail!(
            "{} the system manager did not answer through the system bus within 30 s, and terminal policies on {} need groups; check that D-Bus runs (systemctl status dbus), then start PolyWAN again",
            Code::GroupsUnavailable.as_str(),
            c.terminal_slices.join(", ")
        );
    }
    // The notifiers and the API run on the I/O runtime too.
    let io_handle = io.handle().clone();
    let initial_table = nft_table(
        &cfg,
        &TableInputs {
            identified: nft::Snapshot::of(&cfg, &identification),
            ..TableInputs::default()
        },
    );
    let mut d = Daemon {
        config_path: opts.config.clone(),
        io: Some(io),
        lanes,
        seq: 0,
        nft_flight: None,
        nft_dispatched: 0,
        replacements_dispatched: 0,
        inspection: None,
        foreign_changes: 0,
        inspection_foreign: 0,
        scan_found: Vec::new(),
        inspection_full: false,
        inspect_after: None,
        sysctls_flight: BTreeMap::new(),
        sysctls_applied: BTreeMap::new(),
        installing: true,
        notifier: None,
        probers: crate::heartbeat::Probers::default(),
        heartbeat: None,
        held_token: None,
        started_event: None,
        run_started,
        attempted: false,
        status_line: String::new(),
        notify_retry: None,
        relinquish: None,
        phase: reconcile::Phase::Active,
        guard_intent: BTreeSet::new(),
        rules_reread: None,
        rules_flight: None,
        confirm: BTreeSet::new(),
        config_findings: status_findings(&config_warnings),
        file_differs_since: None,
        file_findings: Vec::new(),
        nft_findings: NftFindings {
            writers: writer_findings(&findings, &events::now_rfc3339()),
            ..NftFindings::default()
        },
        forward_watch: forwarding::Watch::default(),
        forward_chains: nftscan::ForwardChains::default(),
        rejections: detect::Rejections::default(),
        ks: crate::record::Tracker::default(),
        ks_status: status::KillSwitchStatus::default(),
        marked: Vec::new(),
        udp_unreadable: false,
        windows: crate::bootstrap::Windows::default(),
        portal: crate::portal::Portal::default(),
        counters_flight: None,
        offload_changes_dispatched: 0,
        counters_after: false,
        next_counters: Instant::now() + forwarding::READ_EVERY,
        file_check: false,
        reload: None,
        reload_again: false,
        reload_deferred: false,
        applied_ops: 0,
        fatal: None,
        desired_generation: 0,
        applied_generation: 0,
        planned: false,
        last_desired: None,
        applied_rules: None,
        bus: Bus::new(events::instance_id()),
        pending_events: Vec::new(),
        status: watch::channel(Arc::new(Status::default())).0,
        status_dirty: true,
        started: std::time::SystemTime::now(),
        repairs: Vec::new(),
        totals: Arc::default(),
        api: None,
        notify_config: watch::channel(Arc::new(cfg.notify.clone())).0,
        mail: None,
        outages: crate::outage::Tracker::new(&state::boot_id().unwrap_or_default()),
        mail_status: None,
        mail_shown: crate::mail::MailStatus::default(),
        mail_findings: Vec::new(),
        hook_user: None,
        hook_findings: Vec::new(),
        damper: crate::damp::Damper::default(),
        detections: crate::incident::Incidents::default(),
        offload_reported: BTreeMap::new(),
        command: None,
        clearing: None,
        sweeps: crate::portal::Sweeps::default(),
        holders: discover::Holders::default(),
        sweeping: None,
        clear_failed: BTreeSet::new(),
        receipts: VecDeque::new(),
        resetting: None,
        recovery: crate::recovery::Scheduler::default(),
        recovering: None,
        unlabelled: Vec::new(),
        undeclared: Vec::new(),
        sip_flight: None,
        transport_lines: BTreeMap::new(),
        transport_flight: None,
        protocol: cfg.routing.route_protocol,
        layout,
        scope,
        identity_seen: matched_identities(&identification).collect(),
        identity_findings: checks::identification(&cfg, &identification).status_findings(&events::now_rfc3339()),
        identity_pending: BTreeSet::new(),
        gateway_findings: Vec::new(),
        names_owed: Names::default(),
        names_flight: None,
        names_retry: None,
        identification,
        reconciler: reconciler_tx,
        own_port,
        observer: observer_tx.clone(),
        batch_flight: None,
        reread_flight: None,
        rereads_sent: 0,
        resync_flight: false,
        resync_again: false,
        resyncs_sent: 0,
        resyncs_done: 0,
        suspend_epoch: crate::clock::suspend_offset_ms(),
        suspend_checked: crate::clock::suspend_offset_ms(),
        next_suspend_check: Instant::now() + SUSPEND_CHECK,
        resume: None,
        resume_pending: ResumePending::new(),
        system,
        resync_due: interrupted,
        state_dir,
        bindings: (
            status::Bindings::of(&manifest, &cfg),
            status::Bindings::findings(&manifest),
        ),
        manifest,
        paths: BTreeMap::new(),
        active: BTreeMap::new(),
        selected: BTreeMap::new(),
        drained,
        route_failed: BTreeMap::new(),
        offload_reload: false,
        retire_yield: false,
        undecodable: 0,
        routing_resync_owed: false,
        neigh_resync: false,
        offload: crate::offload::Runtime::new(crate::offload::kernel::Release::running()),
        nft_table: initial_table,
        nft_inputs: TableInputs::default(),
        local: BTreeMap::new(),
        overlay_record,
        overlay_record_owed: false,
        overlay_record_flight: false,
        overlay_record_retry: None,
        overlays_routing: BTreeSet::new(),
        overlay_allowed: BTreeMap::new(),
        overlays: crate::overlay::track::Tracker::new(devices).with_peers(peers),
        vpn: crate::vpn::Tracker::default(),
        route_findings: Vec::new(),
        socket_findings: Vec::new(),
        managers: crate::managers::View::default(),
        managers_reader: None,
        managers_stale: BTreeMap::new(),
        connect_findings: Vec::new(),
        manager_findings: Vec::new(),
        groups: groups_task,
        // Until the groups task publishes: the startup test and the groups.
        groups_view: group_check
            .as_ref()
            .map_or_else(crate::groups::runtime::Snapshot::default, |c| c.setup.seed()),
        groups_seq: 0,
        group_findings: Vec::new(),
        tc_gate: group_check
            .as_ref()
            .map_or(crate::groups::tcx::Gate::Untested, |c| c.gate),
        endpoint_names: Vec::new(),
        endpoints_flight: None,
        endpoint_findings: Vec::new(),
        tailscale: crate::tailscale::Watch::default(),
        tailscale_flight: None,
        next_tailscale: Instant::now(),
        tailscale_findings: Vec::new(),
        sockets_flight: None,
        sockets_due: true,
        exceptions_flight: None,
        exceptions_due: true,
        exceptions_scope: crate::exceptions::Scope::default(),
        tail_complete: false,
        exceptions_bound: BTreeSet::new(),
        nft_applied: None,
        external_matched: None,
        external_lapsed: None,
        nft_listing: None,
        nft_missing: false,
        nft_adopted: None,
        backoffs: BTreeMap::new(),
        incidents: status::IncidentLog::default(),
        status_since: events::now_rfc3339(),
        conditions: Vec::new(),
        last_reload: None,
        reload_applying: Vec::new(),
        reloads_committed: 0,
        last_reload_id: None,
        previous_run: status::PreviousRunStatus::default(),
        started_at: std::time::Instant::now(),
        ownership: BTreeMap::new(),
        held_rules: Vec::new(),
        held_routes: Vec::new(),
        held_table: false,
        table_changes: 0,
        removals_seen: 0,
        full_round: None,
        inspect_again: false,
        overruns: 0,
        overrun_due: false,
        overrun_attempt: None,
        overrun_spacing: Duration::ZERO,
        last_overrun: None,
        kill_switch_kinds: reconcile::kill_switch_kinds(layout),
        full_pass: false,
        sysctls_pending: BTreeSet::new(),
        sysctls_repair: BTreeSet::new(),
        sysctls_failed: BTreeMap::new(),
        sysctl_retries: BTreeMap::new(),
        probe_generation: 0,
        batches: 0,
        probe_tx: inbox_tx.clone(),
        boot_id: state::boot_id().unwrap_or_default(),
        dirty: true,
        reread: BTreeSet::new(),
        expiry_checked: std::time::Instant::now(),
        gateways: BTreeMap::new(),
        last_checkpoint: Instant::now(),
        last_pass: Instant::now(),
        cfg,
    };
    if opts.dry_run {
        // FR-DISC-2: the incumbents as the start would read them, never
        // written.
        d.holders = discover::Holders::read(state::runtime_dir(&opts.lock), &d.boot_id);
        return d.dry_run();
    }
    // The Observer and the Reconciler (§12.2, design note 7 D2), supervised
    // with the lanes (FR-REC-7).
    let (ra_tx, ra_rx) = mpsc::channel(crate::ra::QUEUE);
    // A raw socket, as the ICMP probes need anyway.
    let listener = crate::ra::spawn(ra_tx, inbox_tx.clone());
    let observer = tokio::spawn(observer::task::run(
        observer::task::Observer {
            routes: subscription,
            nftables,
            advertisements: ra_rx,
            dumper,
            retired: nftctl::retirements(),
        },
        observer_rx,
        inbox_tx.clone(),
    ));
    let reconciler = tokio::spawn(reconcile::run(client, d.protocol, reconciler_rx, observer_tx));
    let [nft_lane, inspect_lane, persist_lane, wireguard_lane, conntrack_lane] = lane_handles;
    let supervised = supervise(vec![
        ("the observer", watch_result(observer)),
        ("the reconciler", watch_result(reconciler)),
        ("the router advertisement listener", watch_unit(listener)),
        ("the nftables lane", watch_unit(nft_lane)),
        ("the inspection lane", watch_unit(inspect_lane)),
        ("the persistence lane", watch_unit(persist_lane)),
        ("the WireGuard lane", watch_unit(wireguard_lane)),
        ("the conntrack lane", watch_unit(conntrack_lane)),
    ]);
    d.managers_reader = managers_reader;
    // FR-OFL-3: the clock offsets this boot's earlier runs saw.
    if !opts.dry_run {
        let rt = &mut d.offload;
        rt.ppp_clock = crate::offload::pppd::Clock::load_at_start(state::runtime_dir(&opts.lock), &d.boot_id);
        // FR-KS-4: the sweeps a crashed run left.
        d.sweeps = crate::portal::Sweeps::load(state::runtime_dir(&opts.lock), &d.boot_id);
        // FR-DISC-2: the incumbents of this boot's earlier runs.
        d.holders = discover::Holders::load(state::runtime_dir(&opts.lock), &d.boot_id);
        rt.may_hold = offload_left;
        rt.removal_failed = offload_left;
        rt.left_at_start = offload_left;
    }
    // FR-KS-12: the files' `AllowedIPs` before the first pass, whose table
    // cuts them (PK9-R20); the full reconciliations read them through the
    // lane.
    let files = crate::endpoints::read_files(&d.cfg).await;
    d.endpoints_now(files);
    d.windows = crate::bootstrap::Windows::new(&d.cfg, &d.boot_id, window_record, manifest_existed, now_ms());
    d.notifier = sdnotify::Notifier::from_env().map(|n| Arc::new(Mutex::new(sdnotify::Notifications::new(n))));
    // The API sockets (FR-API-1), served on the I/O runtime.
    let endpoints = crate::api::endpoints(&d.cfg).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (orders, orders_rx) = mpsc::channel(crate::api::ORDER_QUEUE);
    let runtime_dir = state::runtime_dir(&opts.lock).to_owned();
    // FR-HOOK-4: the hooks read their own bounded queue of the bus.
    let [email, hooks] = crate::metrics::NOTIFIERS;
    let hook_events = d.bus.add_notifier(hooks, crate::hooks::QUEUE, usize::MAX);
    // FR-MET-2: failed notifications, counted by the notifiers.
    let failures = Arc::new(crate::metrics::Failures::default());
    // FR-HOOK-3: one concurrency limit for hooks and their tests.
    let hook_slots = Arc::new(tokio::sync::Semaphore::new(crate::hooks::CONCURRENCY));
    // FR-HOOK-3: the hook user as resolved at each event and test.
    let hook_user = Arc::new(crate::hooks::UserState::default());
    d.hook_user = Some(hook_user.subscribe());
    io_handle.spawn(crate::hooks::notifier(
        hook_events,
        d.notify_config.subscribe(),
        Arc::clone(&hook_slots),
        Arc::clone(&failures),
        Arc::clone(&hook_user),
    ));
    // FR-MAIL-2: the email queue receives the selected types only.
    let mail_events = d.bus.add_notifier(email, crate::mail::QUEUE, crate::mail::QUEUE_BYTES);
    d.bus.select("email", Some(email_selection(&d.cfg)));
    d.totals().events_dropped = d.bus.dropped();
    // FR-MAIL-3: notification tests take the notifier's sendmail turn.
    let sendmail = crate::mail::Sendmail::default();
    let mail_times = crate::test_hooks::mail_times(crate::mail::Times::default());
    let (stop_mail, mail_stop) = tokio::sync::oneshot::channel();
    // FR-MAIL-5: the email state, loaded under the instance lock before the
    // health initialisation; its open outage stays open.
    let mut mail = crate::mail::Mail::new(
        d.bus.instance().to_owned(),
        mail_times,
        Arc::clone(&failures),
        sendmail.clone(),
    );
    // Subscribed first: what the load publishes (an unreadable file, a
    // restored backlog) is unseen, so the first step reads it (Fable
    // PK13B-F1). A dry run returned earlier: nothing is read or written.
    d.mail_status = Some(mail.status());
    let loaded = crate::mail::persist::load(&d.state_dir.path);
    let handoff = mail.load(
        loaded,
        Some((&d.state_dir.path, _lock.clone())),
        &d.boot_id,
        d.cfg.notify.email.is_some(),
    );
    d.outages.restore(handoff);
    io_handle.spawn(crate::mail::notifier(
        mail_events,
        d.notify_config.subscribe(),
        d.outages.subscribe(),
        mail_stop,
        mail,
    ));
    let shared = crate::api::Shared {
        status: d.status.subscribe(),
        ring: d.bus.ring(),
        latest: d.bus.subscribe(),
        orders,
        tester: Arc::new(crate::notifytest::Tester::new(
            d.notify_config.subscribe(),
            crate::notifytest::Channels {
                sendmail,
                slots: hook_slots,
                instance: d.bus.instance().to_owned(),
                times: mail_times,
                hook_user: Some((Arc::clone(&hook_user), d.notify_config.subscribe())),
            },
        )),
        failures,
        totals: Arc::clone(&d.totals),
        groups: d.groups.clone(),
    };
    d.mail = Some(stop_mail);
    // §9: an API socket path occupied by a foreign or unidentifiable
    // object refuses the start (78, not restarted); any other bind failure
    // exits with 1, and the unit restarts PolyWAN.
    let api = crate::api::Api::start(&io_handle, endpoints, runtime_dir, shared)
        .await
        .map_err(|e| {
            if e.occupied {
                anyhow::Error::new(ConfigRefused(e.message))
            } else {
                anyhow::anyhow!("{}", e.message)
            }
        })?;
    d.api = Some(api);
    // Applied by the first pass, with the failure handling of any other
    // (FR-REC-3, FR-REC-5).
    d.sysctls_pending.extend(d.sysctl_scopes());
    d.load_checkpoint();
    let listing = nftctl::table(&d.cfg.firewall.nft_path).await;
    let managed = d.cfg.firewall.mode == FirewallMode::Managed;
    if managed && let Ok(Some(l)) = &listing {
        // The assignments the table has.
        let mask = d.cfg.routing.fwmark_mask;
        d.nft_adopted = Some(
            d.assignments()
                .into_iter()
                .filter(|(k, interface)| {
                    nftctl::assigns(
                        &l.structure,
                        k.family.key(),
                        interface,
                        mask.encode(FieldValue::path(k.uplink)),
                    )
                })
                .collect(),
        );
    }
    // FR-REC-8: the startup classification, before any mutation.
    let table = match (&listing, managed) {
        (Ok(Some(l)), true) => Some(nftctl::Inventory::of(&l.structure)),
        _ => None,
    };
    let overlays = derived.iter().map(crate::overlay::Overlay::input).collect();
    let (phase, startup) = d.classify(table.as_ref(), overlays);
    d.phase = phase;
    d.check_nft(listing, None);
    d.refresh_kill_switch();
    info!(
        uplinks = d.cfg.uplinks.len(),
        mode = ?d.cfg.firewall.mode,
        "polywan {} started",
        env!("CARGO_PKG_VERSION")
    );
    // FR-EV-1: `start` says how the start found the installation (FR-REC-8).
    let start = match d.phase {
        reconcile::Phase::Installing => StartKind::Cold,
        reconcile::Phase::Active => StartKind::Adopted,
        reconcile::Phase::Repairing => StartKind::Repaired,
    };
    let (reason, detail) = previous_end;
    d.previous_run = status::PreviousRunStatus {
        reason,
        detail: detail.clone(),
    };
    d.started_event = Some(NewEvent::new(
        EventBody::DaemonStarted {
            reason: Some(reason),
            detail,
            start: Some(start),
            digest: Some(d.cfg.digest.clone()),
        },
        format!(
            "polywan {} started: {}; the previous run ended: {}",
            env!("CARGO_PKG_VERSION"),
            startup,
            reason.as_str()
        ),
    ));
    if d.cfg.firewall.mode == FirewallMode::External {
        // FR-FW-2.
        let filter = if d.cfg.routing.overlay_kill_switch {
            ", NAT and the kill switch's filter are"
        } else {
            " and NAT are"
        };
        info!(
            "external firewall mode: marking{filter} the administrator's responsibility: load the output of polywan export-nft"
        );
    }
    // IMPL-12: the heartbeat's coordinator, on this (the routing) runtime,
    // when the service manager asks for keep-alives.
    if let (Some(every), Some(n)) = (crate::heartbeat::interval_from_env(), &d.notifier) {
        let fixed = vec![
            crate::heartbeat::Member::Observer(d.observer.clone()),
            crate::heartbeat::Member::Reconciler(d.reconciler.clone()),
            crate::heartbeat::Member::State(inbox_tx.clone()),
        ];
        d.heartbeat = Some(crate::probe::AbortOnDrop(tokio::spawn(crate::heartbeat::run(
            every,
            fixed,
            d.probers.clone(),
            Arc::clone(n),
        ))));
    }
    d.event_loop(inbox, orders_rx, supervised).await
}

/// An internal task's end, described (FR-REC-7).
type Ended = std::pin::Pin<Box<dyn std::future::Future<Output = String> + Send>>;

/// The end of a task that reports an error.
fn watch_result(h: tokio::task::JoinHandle<std::result::Result<(), String>>) -> Ended {
    Box::pin(async move {
        match h.await {
            Ok(Ok(())) => "ended".to_owned(),
            Ok(Err(e)) => format!("failed: {e}"),
            Err(e) => format!("panicked: {e}"),
        }
    })
}

/// The end of a task that reports nothing.
fn watch_unit(h: tokio::task::JoinHandle<()>) -> Ended {
    Box::pin(async move {
        match h.await {
            Ok(()) => "ended".to_owned(),
            Err(e) => format!("panicked: {e}"),
        }
    })
}

/// The first of `tasks` to end, named: an internal task never ends while
/// the daemon runs (FR-REC-7).
fn supervise(tasks: Vec<(&'static str, Ended)>) -> Ended {
    let all = tasks
        .into_iter()
        .map(|(name, end)| -> Ended { Box::pin(async move { format!("{name} {}", end.await) }) });
    Box::pin(async move { futures_util::future::select_all(all).await.0 })
}

/// IMPL-7, FR-OFL-9 (design note 11 D10): offload objects that a previous
/// run left (a crash, a stop whose removal failed) go before any other
/// mutation, in managed mode, by that run's prepared removal when it is
/// trusted and passes the grammar, else by this release's; then this run's
/// removal is written for `polywan remove-offload`. Returns whether none
/// can be left; otherwise the State removes them by name before its first
/// pass, as a failed removal (Codex PK11A-R36).
async fn start_offload(cfg: &Resolved, runtime_dir: &std::path::Path) -> bool {
    use crate::offload::remove;
    let nft = &cfg.firewall.nft_path;
    let removed = cfg.firewall.mode != FirewallMode::Managed
        || {
            let text = remove::prepared(runtime_dir).map_or_else(nft::offload_removal, |p| p.text);
            let removed = match crate::test_hooks::step("remove the offload objects left by an earlier run") {
                Ok(()) => remove::apply(nft, &text).await,
                Err(e) => Err(e.to_string()),
            };
            match removed {
                Ok(remove::Removed::Applied) => {
                    info!("offload objects left by an earlier run removed");
                    true
                }
                Ok(remove::Removed::Nothing) => true,
                Err(e) => {
                    warn!(
                        "removing the offload objects left by an earlier run: {e}; routes are only withdrawn until they are removed"
                    );
                    false
                }
            }
        };
    if let Err(e) = remove::write(runtime_dir, nft) {
        warn!("{e}: `polywan remove-offload` will use the removal of its own release");
    }
    removed
}

/// Ends the portal-login and bootstrap windows (IMPL-7, FR-PORTAL-2,
/// FR-KS-10): the elements of their sets in PolyWAN's table (managed mode
/// only, FR-FW-2), then the portal-login table's routes. Every stop does
/// it, whatever `on_shutdown`, and a start before any other mutation, so
/// that no window outlives the run that opened it. Failures are logged:
/// the kernel's timeouts end the set elements anyway (FR-KS-4).
async fn end_windows(cfg: &Resolved, layout: Layout, system: &System, client: &Client) {
    if cfg.firewall.mode == FirewallMode::Managed {
        match nftctl::table(&cfg.firewall.nft_path).await {
            Ok(Some(l)) => {
                let flush: String = l
                    .elements
                    .iter()
                    .filter(|(name, elements)| nft::window_set(name) && !elements.is_empty())
                    .map(|(name, _)| format!("flush set inet {} {name}\n", nft::TABLE))
                    .collect();
                if !flush.is_empty()
                    && let Err(e) = nftctl::apply(&cfg.firewall.nft_path, &flush).await
                {
                    warn!("ending the windows' set elements: {e}");
                }
            }
            Ok(None) => {}
            Err(e) => warn!("listing PolyWAN's table to end the windows: {e}"),
        }
    }
    let protocol = cfg.routing.route_protocol;
    for r in system
        .routes
        .values()
        .filter(|r| r.protocol == protocol && r.table == layout.portal_table())
    {
        let key = msg::route_delete_key(r.key(), protocol);
        match client
            .mutate(RouteNetlinkMessage::DelRoute(key), crate::netlink::Mutation::Delete)
            .await
        {
            Ok(()) => info!(family = %r.family, "portal-login window ended"),
            Err(e) if e.errno == crate::netlink::ENOENT || e.errno == crate::netlink::ESRCH => {}
            Err(e) => warn!("ending the portal-login window's route: {e}"),
        }
    }
}

/// Whether `held`, the flowtable the kernel may hold, keeps another device
/// hooked under `dev`'s name (FR-DISC-1, AS-82): the flowtable applied
/// lists the name with the index of a device that still exists, which Linux
/// 6.1 and 6.12 keep hooked when it is renamed away (measured). An index
/// no longer present hooks nothing, and Linux 6.18 and 7.x follow the
/// name (measured; the release between 6.12 and 6.18 where it changed is
/// not established): there the hold lasts one change of the objects, at a rare event.
/// A recreated device whose predecessor is gone (a PPP reconnect) never
/// waits (Fable PK12T-F3). The hold lasts until the objects' change for the
/// new device commits or they are removed (FR-OFL-9): the old device's
/// index reused by another device (rare) holds until then too, a liveness cost
/// only, the path being held on the closed side (security review, Low).
fn hooked_elsewhere(
    held: Option<&nft::Flowtable>,
    dev: &crate::identify::Device,
    links: &BTreeMap<u32, crate::netlink::msg::ObservedLink>,
) -> bool {
    held.and_then(|f| f.incarnations.get(&dev.name))
        .is_some_and(|i| *i != dev.index && links.contains_key(i))
}

/// Whether two tables are equal; the same allocation first, since the
/// desired table changes only at a reload or a snapshot change.
fn same_table(a: &Arc<nft::Table>, b: &Arc<nft::Table>) -> bool {
    Arc::ptr_eq(a, b) || **a == **b
}

/// The table's inputs from the observed system: the producers' snapshot
/// of a pass (design note 9 D16).
#[derive(Clone, Debug, Default, PartialEq)]
struct TableInputs {
    /// The current names of the configured interfaces (FR-FW-5): the
    /// identification's, as `nft::Snapshot::of` gives them.
    identified: nft::Snapshot,
    /// The derived selectors and those of the observed escapes, which stay
    /// whatever the derivations show, so that an observed escape never
    /// outlives its element: at a restart before a derivation, and while a
    /// lost overlay's escapes are withdrawn (FR-REC-2, CG-F2).
    transports: BTreeSet<(u32, u32)>,
    /// The local networks' elements (FR-KS-12), derived from the view
    /// before every table build (CG-F2).
    local: BTreeMap<(UplinkId, Family), Vec<ipnet::IpNet>>,
    /// The open bootstrap windows (FR-KS-10).
    windows: Vec<nft::Window>,
    /// The offload objects' plan (FR-OFL-2), from the view in every pass
    /// (`Daemon::offload_plan`); `None` without offload.
    offload: Option<nft::OffloadPlan>,
}

impl TableInputs {
    /// The generator's snapshot of these inputs.
    fn snapshot(&self) -> nft::Snapshot {
        let mut snapshot = self.identified.clone();
        snapshot.local_networks = self.local.clone();
        snapshot.windows = self.windows.clone();
        snapshot.offload = self.offload.clone();
        for &(value, mask) in &self.transports {
            snapshot.transports.entry(mask).or_default().insert(value);
        }
        snapshot
    }
}

fn nft_table(cfg: &Resolved, inputs: &TableInputs) -> Arc<nft::Table> {
    Arc::new(nft::generate(cfg, &inputs.snapshot()))
}

/// Each declared overlay's remembered cut, used while it routes nothing
/// of a family (FR-KS-12): what it routed when last routing any (already
/// a cut: kept whatever its length, PK9-R22), its files' `AllowedIPs`
/// (`allowed`) longer than `/1` (`/7`) like a route's, and Tailscale's own
/// ranges for one last derived as Tailscale.
fn remembered_cuts(
    cfg: &Resolved,
    record: &state::OverlayRecord,
    allowed: &BTreeMap<String, Vec<ipnet::IpNet>>,
) -> BTreeMap<String, Vec<ipnet::IpNet>> {
    const TAILSCALE: [&str; 2] = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"];
    cfg.overlays
        .iter()
        .map(|o| {
            let remembered = record.overlays.get(&o.interface);
            let tailscale = remembered
                .filter(|r| r.tailscale)
                .map(|_| TAILSCALE.as_slice())
                .unwrap_or_default();
            let cuts = remembered
                .into_iter()
                .flat_map(|r| r.prefixes.iter().map(String::as_str))
                .chain(tailscale.iter().copied())
                .filter_map(|p| p.parse().ok())
                .chain(
                    allowed
                        .get(&o.interface)
                        .into_iter()
                        .flatten()
                        .filter(|p| crate::detect::bypasses(p))
                        .copied(),
                )
                .collect();
            (o.interface.clone(), cuts)
        })
        .collect()
}

/// IMPL-6: a manifest this release does not recognise stops the start with
/// exit status 78, naming the file and the clean-start procedure (other
/// commands exit with 1, §9).
pub fn unrecognised(e: &state::StateError) -> ConfigRefused {
    ConfigRefused(state::unrecognised_coded(e))
}

/// IMPL-6 without a manifest: PolyWAN's tagged rules and routes in the
/// configured ranges, its nftables table (in managed mode: in external
/// mode the administrator loads it, FR-FW-2) or its pinned group links
/// refuse the start; an inspection that fails refuses it too, never
/// counting as absence.
async fn orphaned(system: &crate::system::System, layout: Layout, cfg: &Resolved) -> checks::Findings {
    let mut found: Vec<String> = checks::orphans(system, layout, cfg.routing.route_protocol)
        .into_iter()
        .collect();
    if cfg.firewall.mode == FirewallMode::Managed {
        match nftctl::table(&cfg.firewall.nft_path).await {
            Ok(None) => {}
            Ok(Some(_)) => found.push(format!("the table inet {} exists", nft::TABLE)),
            Err(e) => found.push(format!(
                "whether the table inet {} exists cannot be checked: {e}",
                nft::TABLE
            )),
        }
    }
    // PolyWAN's pins only: files that are not PolyWAN's are left alone
    // (INV-7).
    let pins = crate::groups::pins::dir();
    match crate::groups::pins::inventory_at(pins) {
        // Group links only: a test pin (another check's, or one its child
        // left) is no group link, and the groups check removes dead ones.
        Ok(inv)
            if !inv
                .pins
                .keys()
                .any(|n| matches!(n, crate::groups::pins::Name::Group { .. })) => {}
        Ok(_) => found.push(format!("pinned group links exist under {}", pins.display())),
        Err(e) => found.push(format!("{} cannot be listed: {e}", pins.display())),
    }
    let mut f = checks::Findings::default();
    if !found.is_empty() {
        f.error(
            Code::StateUnrecognised,
            Object::daemon(),
            "PolyWAN's objects exist without the manifest that binds their numbers".to_owned(),
            format!(
                "To start clean, {}. Why: PolyWAN never adopts its objects without the manifest that binds their numbers, and it found: {}.",
                state::clean_start_without_manifest(),
                found.join("; ")
            ),
        );
    }
    f
}

/// The event types the email queue admits: none without email (FR-MAIL-2).
fn email_selection(cfg: &Resolved) -> Vec<String> {
    cfg.notify.email.as_ref().map(|e| e.events.clone()).unwrap_or_default()
}

/// The snapshot of the system as `derived` shows it, for `export-nft` and
/// external mode's comparison (FR-FW-2, FR-KS-5): the derived overlays'
/// transports. The other runtime sets belong to features external mode
/// does not offer (local networks, windows).
pub fn observed_snapshot(
    cfg: &Resolved,
    identification: &crate::identify::Identification,
    derived: &[crate::overlay::Overlay],
) -> nft::Snapshot {
    TableInputs {
        identified: nft::Snapshot::of(cfg, identification),
        transports: derived
            .iter()
            .filter_map(|o| o.outcome.derived().map(|d| d.transport))
            .collect(),
        ..TableInputs::default()
    }
    .snapshot()
}

/// [`observed_snapshot`] of the running system: dumped, its WireGuard
/// devices read, its overlays derived.
pub async fn observe_snapshot(cfg: &Resolved) -> Result<nft::Snapshot> {
    let client = Client::new().context("netlink socket")?;
    let system = observer::full(&client, &Scope::of(cfg))
        .await
        .map_err(|e| anyhow::anyhow!("dump: {e}"))?
        .system;
    let (devices, _) = crate::overlay::read_devices(cfg, &system).await;
    let identification = crate::identify::identify(cfg, &system.links, &BTreeMap::new());
    Ok(observed_snapshot(
        cfg,
        &identification,
        &crate::overlay::derive(cfg, &system, &devices),
    ))
}

/// The system checks of online `check-config` (§9, FR-CFG-8) on a
/// configuration whose trust and accounts passed: those of startup (the
/// orphan check too, `without_manifest`) and the flowtable inspection
/// that a reload requires.
pub async fn check_system(cfg: &Resolved, without_manifest: bool, runtime_dir: &Path) -> Result<checks::Findings> {
    let mut f = checks::kernel(&crate::test_hooks::osrelease());
    let release = crate::offload::kernel::Release::running();
    f.extend(checks::offload_inactive(cfg, release.as_ref()));
    f.extend(checks::hypothetical(checks::offload_udp_timeout(cfg, release.as_ref())));
    f.extend(checks::offload_ipsec_unfollowed(
        cfg,
        release.as_ref(),
        crate::netlink::xfrm::available,
        crate::netlink::xfrm::pfkey_present,
    ));
    f.extend(checks::offload_kernel(
        cfg.routing.flow_offload,
        cfg.firewall.mode == FirewallMode::Managed && !cfg.downlinks.is_empty(),
        crate::offload::kernel::Release::running().as_ref(),
    ));
    if cfg.firewall.mode == FirewallMode::Managed {
        let v = nftctl::run(&cfg.firewall.nft_path, &["--version"], None)
            .await
            .unwrap_or_default();
        f.extend(checks::nftables(&v));
    }
    let layout = Layout::of(cfg);
    // FR-POL-6's lists read every route of main (PK9-D4).
    let scope = Scope {
        all_main: true,
        ..Scope::of(cfg)
    };
    let client = Client::new().context("netlink socket")?;
    let system = observer::full(&client, &scope)
        .await
        .map_err(|e| anyhow::anyhow!("dump: {e}"))?
        .system;
    // FR-DISC-1: both identity conflicts, reported without refusing, and
    // the ports named as lines (FR-CFG-12).
    let identification = crate::identify::identify_in(cfg, &system, &BTreeMap::new());
    f.extend(checks::identification(cfg, &identification));
    // FR-DISC-3's cold-start diagnostic, without the running daemon's
    // retained gateways (its status reports those).
    let holders = discover::Holders::read(runtime_dir, &state::boot_id().unwrap_or_default());
    let discovered = discover::discover(cfg, &identification, &system, cfg.routing.route_protocol, &holders);
    f.extend(checks::gateway_findings(cfg, &identification, &system, &discovered));
    let ppp = ppp_once(cfg, &identification, &system, runtime_dir).await;
    let below = checks::below_configured(cfg, &identification, &ppp.inputs(&system.links, &system.bridge_vlans));
    let (found, ruleset, generation) = system_findings(&system, cfg, &identification, &below).await;
    f.extend(found);
    let (devices, _) = crate::overlay::read_devices(cfg, &system).await;
    let derived = crate::overlay::derive(cfg, &system, &devices);
    f.extend(crate::overlay::checks(
        cfg,
        &identification,
        &system,
        &derived,
        true,
        true,
    ));
    f.extend(checks::hypothetical(
        offload_checks(cfg, &identification, &system, &devices, &ruleset, generation, &ppp).await,
    ));
    f.extend(crate::endpoints::checks(cfg));
    // FR-KS-12: the local networks as the kill switch derives them, the
    // remembered cuts included (PK9-F53).
    if cfg.routing.overlay_kill_switch {
        let record = match (state::StateDir {
            path: cfg.state_dir.clone(),
        })
        .overlays()
        {
            Ok(Data::Found(o)) => o,
            Ok(Data::Missing) => state::OverlayRecord::default(),
            Ok(Data::Discarded { error, .. }) | Err(error) => {
                f.notes.push(format!("the overlay record is not used: {error}"));
                state::OverlayRecord::default()
            }
        };
        let read = crate::endpoints::read_files(cfg).await;
        let local = crate::localnet::derive(
            cfg,
            &identification,
            &system,
            &scope,
            &derived,
            &remembered_cuts(cfg, &record, &read.allowed),
            std::time::Instant::now(),
            &BTreeSet::new(),
        );
        f.notes.extend(crate::localnet::notes(cfg, &local));
    }
    if without_manifest {
        f.extend(orphaned(&system, layout, cfg).await);
    }
    // The flowtable inspection of a reload, which refuses when it fails;
    // its findings once, also when the ruleset's inspection above failed.
    match nftctl::flowtables(&cfg.firewall.nft_path).await {
        Ok(r) => {
            for d in checks::flowtables(&r, cfg, &identification, &below).items {
                if !f.items.contains(&d) {
                    f.items.push(d);
                }
            }
        }
        Err(e) => f
            .items
            .push(Diagnostic::not_checked(format!("cannot inspect the flowtables: {e}"))),
    }
    f.extend(checks::unmanaged_family(
        &cfg.config,
        &system,
        &checks::forwarding(sysctl::read),
    ));
    // FR-KS-1, FR-KS-6 and FR-POL-6's lists (design D13).
    f.extend(detect::unmanaged_egress(cfg, &identification, &system));
    f.extend(detect::kill_switch_families(cfg, &identification, &system, true));
    // FR-DISC-10 (without the running daemon's health: every IPv4 path
    // ready counts as usable) and FR-ROUTE-11 (design note 12 D9).
    let ready_v4 = |u: UplinkId| {
        discovered
            .get(&PathKey {
                uplink: u,
                family: Family::V4,
            })
            .is_some_and(|d| d.ready.is_ok())
    };
    f.extend(detect::findings(&detect::discovery::translation_detections(
        cfg,
        &identification,
        &system,
        ready_v4,
    )));
    f.extend(detect::findings(&detect::discovery::family_detections(
        cfg,
        &identification,
        &system,
    )));
    f.extend(detect::lost_destinations(cfg, &identification, &system));
    f.extend(detect::shadowed(cfg, &system));
    f.extend(checks::uid0_policies(cfg));
    // FR-ROUTE-9, FR-ROUTE-10 (design note 9 D7 to D9).
    let now = std::time::Instant::now();
    let mut vpn = crate::vpn::Tracker::default();
    vpn.observe(cfg, &identification, &system, now);
    let mut found: Vec<detect::Detection> = vpn.detections().cloned().collect();
    found.extend(detect::routes::observed(
        cfg,
        &identification,
        &system,
        &devices,
        &derived,
        now,
    ));
    if !cfg.overlays.is_empty() || vpn.in_use() {
        let transports: BTreeSet<(u32, u32)> = derived
            .iter()
            .filter_map(|o| o.outcome.derived().map(|d| d.transport))
            .collect();
        match crate::sockets::read(cfg.routing.fwmark_mask.mask(), transports.clone()).await {
            Ok(r) => found.extend(crate::sockets::detections(cfg, &transports, &r.sockets, &r.owners)),
            Err(e) => f.notes.push(format!("cannot read the kernel's socket tables: {e}")),
        }
    }
    f.extend(detect::findings(&found));
    // FR-FW-2: the loaded table against the derivation.
    if cfg.firewall.mode == FirewallMode::External
        && let Ok(Some(l)) = nftctl::table(&cfg.firewall.nft_path).await
    {
        let snapshot = observed_snapshot(cfg, &identification, &derived);
        let table = nft::generate(cfg, &snapshot);
        let transports = external::transports_differ(&table, &l, now_ms());
        let found = external::compare(cfg, &snapshot, &table, &l.structure, transports);
        if !found.is_empty() {
            f.warning(
                Code::ExternalRulesetMismatch,
                Object::daemon(),
                external::SUMMARY.to_owned(),
                external::detail(&found),
            );
        }
    }
    Ok(f)
}

/// The checks of the observed system that startup and `check-config`
/// share: routing, downlinks, probe targets, sysctls, networkd and the
/// nftables ruleset; with the ruleset's listing.
/// The system's findings, with the ruleset's listing and the generation
/// read just before it ([`nftctl::generation`]); `below`, the devices
/// below the configured interfaces that the flowtable check compares
/// ([`checks::flowtables`]).
async fn system_findings(
    system: &System,
    cfg: &Resolved,
    identification: &crate::identify::Identification,
    below: &BTreeMap<String, Vec<crate::offload::eligible::Below>>,
) -> (
    checks::Findings,
    std::result::Result<serde_json::Value, String>,
    Option<u32>,
) {
    let mut f = checks::routing_of(system, cfg, false);
    f.extend(checks::downlinks(system, cfg, identification));
    f.extend(checks::targets(&checks::local_addresses(system), cfg, identification));
    f.extend(checks::accept_ra(cfg, identification, sysctl::read));
    // §4.6: in the startup log and in `check-config` (FR-API-8).
    // With manage_sysctls = true the settings PolyWAN will change are one
    // information, without it each one is a warning.
    match sysctl::differences(&sysctl::desired(cfg, identification), sysctl::read) {
        Ok(differences) if cfg.routing.manage_sysctls => {
            if let Some((summary, detail)) = sysctl::planned_texts(&differences) {
                f.info(
                    Code::SysctlChangesPlanned,
                    Object::setting("routing.manage_sysctls"),
                    summary,
                    detail,
                );
            }
        }
        Ok(differences) => {
            for d in differences {
                let (key, value) = (d.setting.display(), d.setting.value);
                f.warning(
                    Code::SysctlDiffers,
                    Object::setting(&key),
                    format!("{key} is {} and should be {value}", d.current),
                    format!(
                        "Set it with sysctl -w {key}={value}, and in a file of /etc/sysctl.d to keep it after a reboot, or set manage_sysctls = true to let PolyWAN set it. Why: with manage_sysctls = false PolyWAN leaves the sysctls to you, and its routing relies on this value."
                    ),
                );
            }
        }
        Err(e) => warn!("reading the sysctls PolyWAN compares: {e}"),
    }
    let downlink_names = identification.downlink_names();
    if checks::networkd_running() {
        f.extend(checks::networkd(Path::new("/")));
    }
    let generation = nftctl::generation().await;
    let listing = nftctl::ruleset(&cfg.firewall.nft_path).await;
    match &listing {
        Ok(r) => {
            // The networks of the downlinks' global addresses (FR-NAT-4).
            let downlinks: Vec<ipnet::IpNet> = system
                .addresses
                .values()
                .filter(|a| a.scope == 0)
                .filter(|a| {
                    system
                        .links
                        .get(&a.index)
                        .is_some_and(|l| downlink_names.contains(&l.name))
                })
                .filter_map(|a| ipnet::IpNet::new(a.address, a.prefix_len).ok().map(|n| n.trunc()))
                .collect();
            f.extend(checks::ruleset(r, cfg, identification, &downlinks, below));
            // FR-UDP-5: iptables-nft's CT targets are read from its own
            // listing; without it, nothing is reported (best effort).
            if cfg.udp_recovery_on() {
                let sip = nftscan::sip_helpers(r, &downlink_names);
                let iptables = if sip.xt_ct.is_empty() {
                    Vec::new()
                } else {
                    match nftctl::iptables_raw(&sip.xt_ct).await {
                        Ok(saved) => nftscan::iptables_sip(&saved, &downlink_names),
                        Err(e) => {
                            f.notes
                                .push(format!("cannot inspect iptables-nft's helper assignments: {e}"));
                            Vec::new()
                        }
                    }
                };
                f.extend(checks::sip_helper(&sip.rules, &iptables));
            }
        }
        Err(e) => f.notes.push(format!("cannot inspect the nftables ruleset: {e}")),
    }
    (f, listing, generation)
}

/// `cfg`'s PPP devices on `system` identified once, as the daemon does at
/// its first pass (NetworkManager, pppd's files, this boot's clock record
/// in `runtime_dir` read, never written): startup's and online
/// `check-config`'s.
async fn ppp_once(
    cfg: &Resolved,
    identification: &crate::identify::Identification,
    system: &System,
    runtime_dir: &Path,
) -> PppOnce {
    let clock = state::boot_id().map_or_else(
        |_| crate::offload::pppd::Clock::default(),
        |b| crate::offload::pppd::Clock::load(runtime_dir, &b),
    );
    let nm = async { crate::managers::read_once().await.and_then(|n| n.ppp) };
    PppOnce::read(cfg, identification, &system.links, clock, nm).await
}

/// Online `check-config`'s offload causes (FR-OFL-7, FR-OFL-8, FR-CT-4,
/// FR-CFG-8), as the daemon finds them at its first pass: the candidate's
/// plan on the observed system, its PPP devices identified as the daemon
/// does (`ppp`), the scanner over `ruleset` and its other sources, the
/// traffic control of the plan's devices and the routing causes. Without
/// offload only the conntrack zones.
async fn offload_checks(
    cfg: &Resolved,
    identification: &crate::identify::Identification,
    system: &System,
    devices: &crate::overlay::Devices,
    listing: &std::result::Result<serde_json::Value, String>,
    generation: Option<u32>,
    ppp: &PppOnce,
) -> checks::Findings {
    use crate::offload::{self, scan};
    let ruleset = listing.as_ref().ok();
    let mut f = checks::Findings::default();
    let names = nft::Snapshot::of(cfg, identification);
    let kernel = offload::kernel::Release::running();
    let plan = offload::plan(
        cfg,
        &names,
        kernel.as_ref(),
        &ppp.inputs(&system.links, &system.bridge_vlans),
        &BTreeSet::new(),
    );
    let active = plan.inactive.is_none();
    let field = cfg.routing.fwmark_mask.mask();
    let mut tracker = crate::overlay::track::Tracker::new(devices.clone());
    tracker.derive(cfg, system);
    let marks = tracker.own_marks(field);
    // A failed nftables listing (reported by the ruleset checks) still
    // leaves iptables-legacy's and ebtables' tables to read (Codex
    // PK11B-T66).
    {
        let none = serde_json::Value::Null;
        let sources = nftctl::scan_sources(&cfg.firewall.nft_path, ruleset.unwrap_or(&none), generation).await;
        let scope = offload::scan_scope(
            &names,
            Some(&plan),
            &system.links,
            marks.iter().map(|(_, v, _)| *v).collect(),
            field,
        );
        let mut found = scan::scan(
            &scan::Inputs {
                ruleset,
                sets: &sources.sets,
                nft_saved: &sources.nft_saved,
                nft_kernel: &sources.nft_kernel,
                legacy: &sources.legacy,
                ebtables: &sources.ebtables,
            },
            &scope,
        );
        // A failed listing is said, not only logged (owner, Codex
        // PK11B-T70): the approved "cannot tell" text.
        if let Err(e) = listing {
            found.push(scan::Found {
                code: Code::OffloadInspectionIncomplete,
                interface: None,
                place: "the nftables ruleset".to_owned(),
                rule: String::new(),
                what: format!("cannot list it ({e})"),
            });
        }
        f.extend(checks::offload_scan(&found, cfg.routing.flow_offload, active));
    }
    if !active {
        return f;
    }
    // The traffic control of every eligible stack's devices.
    let mut stacks: BTreeSet<&str> = BTreeSet::new();
    for i in &plan.interfaces {
        if let offload::eligible::Eligibility::Eligible(stack) = &i.eligibility {
            stacks.extend(stack.iter().map(String::as_str));
        }
    }
    let watched: BTreeSet<u32> = system
        .links
        .values()
        .filter(|l| stacks.contains(l.name.as_str()))
        .map(|l| l.index)
        .collect();
    // Online check-config runs outside the unit's sandbox, where no
    // system-call filter can refuse `bpf`.
    let reading = crate::netlink::tc::read_once(&watched, crate::groups::tcx::Gate::Query).await;
    let mut found = Vec::new();
    for (index, r) in &reading {
        let name = system
            .links
            .get(index)
            .map_or_else(|| format!("#{index}"), |l| l.name.clone());
        let (read, failed) = match r {
            Ok(c) => (Some(c), None),
            Err(e) => (None, Some(e)),
        };
        found.extend(tc_found(&name, read, failed));
    }
    f.extend(checks::offload_tc(&found, cfg.routing.flow_offload));
    let marks: Vec<(u32, u32)> = marks.into_iter().map(|(_, v, m)| (v, m)).collect();
    f.extend(checks::offload_routing(
        system,
        cfg.routing.route_protocol,
        &marks,
        cfg.routing.flow_offload,
        true,
    ));
    f
}

/// One device's traffic-control findings (`name`): its classifiers'
/// verdicts, and a failed reading as "inspection incomplete".
fn tc_found(
    name: &str,
    read: Option<&Vec<crate::netlink::tc::Classifier>>,
    failed: Option<&String>,
) -> Vec<crate::offload::scan::Found> {
    use crate::netlink::tc::Verdict;
    use crate::offload::scan::Found;
    let mut found: Vec<Found> = read
        .into_iter()
        .flatten()
        .map(|c| Found {
            code: match c.verdict {
                Verdict::Mark => Code::OffloadTcMarkFilter,
                Verdict::Unknown => Code::OffloadInspectionIncomplete,
            },
            interface: Some(name.to_owned()),
            place: format!("tc {name}"),
            rule: c.object.clone(),
            what: c.what.clone(),
        })
        .collect();
    if let Some(e) = failed {
        found.push(Found {
            code: Code::OffloadInspectionIncomplete,
            interface: Some(name.to_owned()),
            place: format!("tc {name}"),
            rule: String::new(),
            what: e.clone(),
        });
    }
    found
}

/// The findings of a configuration's validation that the status shows
/// (FR-API-8's S). `group_covered_by_unit` is not one of them: in the
/// status it is the groups task's, information shown while a control group
/// is covered (FR-GRP-1), and its row has no warning there; the
/// validation's warning stays in the startup log, in `check-config` and in
/// `reload`'s answer.
fn status_findings(warnings: &[Diagnostic]) -> Vec<Finding> {
    let since = events::now_rfc3339();
    warnings
        .iter()
        .filter(|w| w.code.meta().appears.status && w.code != Code::GroupCoveredByUnit)
        .filter_map(|w| w.status_finding(&since))
        .collect()
}

/// FR-CFG-18 and FR-CFG-7: the findings about the configuration file at
/// `path` as it is on disk, against the running configuration's digest;
/// `changed`: it has differed for at least [`FILE_CHANGED_AFTER`].
fn file_findings(path: &str, running: &str, c: &worker::ConfigFile, changed: bool, since: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut add = |code, severity, summary: String, detail: String| {
        findings.extend(logged(Finding::new(
            code,
            severity,
            Object::daemon(),
            summary,
            detail,
            since.to_owned(),
        )));
    };
    if changed {
        match &c.state {
            worker::FileState::Valid(_) => add(
                Code::ConfigNotReloaded,
                Severity::Info,
                format!("{path} changed and was not reloaded"),
                format!(
                    "Check the edited configuration with polywan check-config, then apply it with polywan reload. Why: {path} changed after PolyWAN loaded it; the next start, a reboot included, reads it as it is now."
                ),
            ),
            worker::FileState::Invalid { problem, .. } => add(
                Code::ConfigFileInvalid,
                Severity::Warning,
                format!("{path} is invalid: the next start would fail"),
                format!(
                    "Fix {path} ({problem}), or restore the running version, before the next start: PolyWAN keeps running with the configuration it loaded, but would not start with the file as it is."
                ),
            ),
            worker::FileState::Unreadable(why) => add(
                Code::ConfigFileInvalid,
                Severity::Warning,
                format!("{path} cannot be read: the next start would fail"),
                format!(
                    "Restore {path} ({why}) before the next start: PolyWAN keeps running with the configuration it loaded, but would not start without the file."
                ),
            ),
        }
    }
    if c.default_digest.as_deref().is_some_and(|d| d != running) {
        let default = config::DEFAULT_PATH;
        add(
            Code::DefaultConfigDiffers,
            Severity::Warning,
            format!("{default} differs from the running configuration {path}"),
            format!(
                "Run PolyWAN with --config {default} or make {default} the file it runs. Why: this daemon runs {path}, while the next start of the packaged service and the systemd generator read {default}."
            ),
        );
    }
    findings
}

/// The new findings, each holding since the time of an earlier finding of
/// the same code and object: a condition that lasts keeps its first time,
/// with the texts observed now.
fn keep_since(old: &[Finding], new: Vec<Finding>) -> Vec<Finding> {
    new.into_iter()
        .map(
            |f| match old.iter().find(|o| o.code() == f.code() && o.object() == f.object()) {
                Some(o) => f.with_since(o.since().to_owned()),
                None => f,
            },
        )
        .collect()
}

/// Replaces `slot` with the runtime findings of `found`, each lasting one
/// keeping its first time, as [`replace_findings`]; whether anything
/// changed.
fn refresh(slot: &mut Vec<Finding>, found: &[detect::Detection]) -> bool {
    let since = events::now_rfc3339();
    replace_findings(slot, found.iter().filter_map(|d| d.finding(&since)).collect())
}

/// The overall status's reasons (FR-API-7): the codes of the active
/// degraded findings, each once.
fn reasons(findings: &[Finding]) -> Vec<Code> {
    let codes: BTreeSet<Code> = findings
        .iter()
        .filter(|f| f.severity() == Severity::Degraded)
        .map(Finding::code)
        .collect();
    codes.into_iter().collect()
}

/// How long the file on disk may differ from the running configuration
/// before the status says so (FR-CFG-18).
const FILE_CHANGED_AFTER: Duration = Duration::from_secs(60);

/// A finding that refuses nothing, in the log at its severity's level:
/// information at info, the rest at warn.
fn log_finding(d: &Diagnostic) {
    if d.severity == crate::doc::CheckSeverity::Info {
        info!("{} {d}", d.code.as_str());
    } else {
        warn!("{} {d}", d.code.as_str());
    }
}

fn report(f: &checks::Findings) -> Result<()> {
    for w in f.items.iter().filter(|d| !d.is_error()) {
        log_finding(w);
    }
    for n in &f.notes {
        warn!("{n}");
    }
    if f.has_errors() {
        // Each with its code, as every finding in the log (FR-API-7).
        let errors: Vec<String> = f
            .items
            .iter()
            .filter(|d| d.is_error())
            .map(|d| format!("{} {d}", d.code.as_str()))
            .collect();
        bail!("{}", errors.join("\n"));
    }
    Ok(())
}

impl Daemon {
    /// FR-REC-8: classifies PolyWAN's artifacts against the layout: none
    /// (cold installation), complete (adoption), or partial (the kinds of
    /// every installation's static rules, or the table, missing), which
    /// selects the diff's phase (design note 7 D12). Logged, and returned
    /// with the words `daemon_started` says.
    /// FR-REC-8's classification: `table` what PolyWAN's table holds
    /// (managed mode, the table present), `overlays` the overlays as
    /// startup derived them.
    fn classify(
        &self,
        table: Option<&nftctl::Inventory>,
        overlays: Vec<crate::plan::OverlayInput>,
    ) -> (reconcile::Phase, String) {
        let observed = reconcile::observed_rules(&self.system, self.layout, self.protocol);
        let routes = self
            .system
            .routes
            .values()
            .any(|r| reconcile::is_own_route(r, self.layout, self.protocol));
        if observed.is_empty() && !routes && table.is_none() {
            info!("startup: no PolyWAN artifact present: cold installation");
            return (reconcile::Phase::Installing, "cold installation".into());
        }
        // The kinds FR-REC-8 lists (guards and landings, selection rules,
        // local policy pairs, the derived overlays' rules, the table and
        // the kill switch's stages), from the desired rules; an uplink's
        // own rules (an overlay's pinned rule is the overlay's) depend on
        // its addresses and on whether it is new, and do not make a state
        // partial.
        let input = Input {
            interfaces: Input::current_interfaces(&self.cfg, &self.identification),
            overlays,
            ..Input::default()
        };
        let desired = plan::plan(&self.cfg, &input);
        let mut missing: BTreeSet<String> = BTreeSet::new();
        for r in &desired.rules {
            let per_uplink = match r.kind {
                RuleKind::PinnedLookup(id) => self.cfg.uplink(id).is_some(),
                RuleKind::ProbeLookup(_) | RuleKind::SourceLookup(_) | RuleKind::SourceGuard => true,
                _ => false,
            };
            if !per_uplink && !observed.iter().any(|o| o.is(r, self.protocol)) {
                let kind = format!("{:?}", r.kind);
                missing.insert(kind.split('(').next().unwrap_or(&kind).to_owned());
            }
        }
        if self.cfg.firewall.mode == FirewallMode::Managed {
            match table {
                None => {
                    missing.insert("the nftables table".into());
                }
                Some(inv)
                    if self.cfg.routing.overlay_kill_switch
                        && !crate::nft::KS_DISPATCH
                            .iter()
                            .all(|(hook, from, to)| inv.dispatches(hook, from, to)) =>
                {
                    missing.insert("the kill switch's stages".into());
                }
                Some(_) => {}
            }
        }
        if missing.is_empty() {
            info!("startup: PolyWAN's artifacts present: adoption");
            (reconcile::Phase::Active, "adoption".into())
        } else {
            let missing: Vec<String> = missing.into_iter().collect();
            warn!(missing = ?missing, "startup: PolyWAN's artifacts partly present: repairing what is missing first");
            (
                reconcile::Phase::Repairing,
                format!("partial state repaired (missing: {})", missing.join(", ")),
            )
        }
    }

    fn hysteresis(&self, id: UplinkId) -> Hysteresis {
        let h = &self
            .cfg
            .uplink(id)
            .expect("paths exist only for configured uplinks")
            .health;
        Hysteresis {
            fall: h.fall,
            rise: h.rise,
        }
    }

    /// Drops the paths that `keep` rejects and stops their probers.
    fn prune_paths(&mut self, keep: impl Fn(&PathKey) -> bool) {
        // Dropping a path's prober aborts it.
        self.paths.retain(|k, _| keep(k));
    }

    /// Discovery with gateway retention (FR-DISC-3): each automatic path's
    /// memory applied to discovery's result, with the starts and ends of
    /// retention.
    fn discover(&mut self) -> (BTreeMap<PathKey, Discovered>, BTreeMap<PathKey, discover::retain::Edge>) {
        let mut out = discover::discover(
            &self.cfg,
            &self.identification,
            &self.system,
            self.protocol,
            &self.holders,
        );
        let now = std::time::Instant::now();
        let boottime_ms = now_ms();
        let mut edges = BTreeMap::new();
        // The VPN candidate depends on the family only: once per family.
        let mut vpn: BTreeMap<Family, Option<&str>> = BTreeMap::new();
        for (key, d) in &mut out {
            let learnt = discover::last_gateway(&self.system, key.family, d, boottime_ms);
            let cx = discover::retain::Context {
                system: &self.system,
                now,
                boottime_ms,
                vpn: *vpn.entry(key.family).or_insert_with(|| {
                    crate::vpn::candidate(&self.cfg, &self.identification, &self.system, key.family, now)
                }),
            };
            if let Some(e) = self.gateways.entry(*key).or_default().apply(d, learnt, &cx) {
                edges.insert(*key, e);
            }
        }
        self.gateways.retain(|k, _| out.contains_key(k));
        self.holders.update(&self.cfg, &out);
        (out, edges)
    }

    /// IMPL-6: an unreadable checkpoint is ignored and every path starts
    /// cold (FR-HEALTH-1).
    fn load_checkpoint(&mut self) {
        let structure: state::RecordedStructure = self.cfg.structural().into();
        let read = self.state_dir.checkpoint();
        // The last gateways' own validity, apart from warm health's
        // (FR-DISC-3, PK12-D5).
        let gateways = match &read {
            Ok(Data::Found(c)) if c.valid_for_gateways(&self.boot_id, now_ms(), &structure) => Some(c.clone()),
            _ => None,
        };
        let checkpoint = match read {
            Ok(Data::Found(c)) if c.valid(&self.boot_id, now_ms(), &structure) => Some(c),
            Ok(Data::Found(_) | Data::Missing) => None,
            Ok(Data::Discarded { error: e, .. }) | Err(e) => {
                warn!(
                    "{} the health checkpoint is ignored ({e}): every path starts cold",
                    Code::HealthCheckpointIgnored.as_str()
                );
                None
            }
        };
        // The last gateways first, matched by the observed identity
        // (ifindex, source and prefix).
        let raw = discover::discover(
            &self.cfg,
            &self.identification,
            &self.system,
            self.protocol,
            &self.holders,
        );
        for p in gateways.iter().flat_map(|c| &c.paths) {
            let (Some(uplink), Some(family), Some(lg)) = (
                UplinkId::new(p.uplink),
                Family::ALL.into_iter().find(|f| f.key() == p.family),
                p.last_gateway.as_ref(),
            ) else {
                continue;
            };
            let key = PathKey { uplink, family };
            let Some(d) = raw.get(&key) else { continue };
            if let Some(ifindex) = p.ifindex
                && Some(ifindex) == d.ifindex
                && d.source == Some(lg.source)
                && let Some(l) = discover::retain::Learnt::restored(ifindex, lg, now_ms())
            {
                info!(uplink = p.uplink, family = %family, gateway = %l.gateway, "last gateway restored from the checkpoint");
                self.gateways.entry(key).or_default().last = Some(l);
            }
        }
        let (discovered, edges) = self.discover();
        // FR-DISC-3's cold-start diagnostic at startup.
        let hidden = checks::gateway_findings(&self.cfg, &self.identification, &self.system, &discovered);
        for w in &hidden.items {
            warn!("{} {w}", w.code.as_str());
        }
        // With their lifecycle events, as at every later discovery.
        let found = hidden.status_findings(&events::now_rfc3339());
        self.status_dirty |= replace_findings(&mut self.gateway_findings, found);
        for (key, e) in &edges {
            if let Some(u) = self.cfg.uplink(key.uplink) {
                info!(uplink = %u.name, family = %key.family, edge = ?e, "gateway retention at startup");
                self.pending_events.push(retention_event(&u.name, key.family, e));
            }
        }
        for (key, d) in discovered {
            let ready = d.ready.as_ref().ok();
            let warm = checkpoint.as_ref().and_then(|c| {
                let p = c
                    .paths
                    .iter()
                    .find(|p| p.uplink == key.uplink.get() && p.family == key.family.key())?;
                let same = p.ifindex == d.ifindex
                    && p.source == ready.map(|r| r.source)
                    && p.gateway == ready.and_then(|r| r.gateway);
                same.then_some(health::Snapshot {
                    state: if p.up { health::State::Up } else { health::State::Down },
                    passes: p.passes,
                    failures: p.failures,
                })
            });
            let reason = d.ready.as_ref().err().copied().unwrap_or(Reason::Startup);
            let machine = Machine::new(ready.is_some(), reason, warm);
            info!(uplink = key.uplink.get(), family = %key.family, state = ?machine.state(), warm = warm.is_some(), "initial path state");
            self.paths.insert(key, PathRuntime::new(Some(d), machine));
        }
        if let Some(c) = checkpoint {
            let ids = |v: &[u8]| v.iter().filter_map(|i| UplinkId::new(*i)).collect::<BTreeSet<_>>();
            self.active.insert(Family::V4, ids(&c.active_v4));
            self.active.insert(Family::V6, ids(&c.active_v6));
        }
    }

    /// The comparisons of PolyWAN's table listed by an inspection
    /// (FR-REC-6, FR-FW-2).
    /// `names`: the kernel's interfaces by index around the listing, when
    /// known (`nftctl::bracketed_names`).
    fn check_nft(
        &mut self,
        listing: std::result::Result<Option<nftctl::Listing>, String>,
        names: Option<&BTreeMap<u32, String>>,
    ) {
        if self.cfg.firewall.mode == FirewallMode::External {
            match listing {
                Ok(Some(l)) => {
                    self.condition(Code::ExternalRulesetMissing, Object::daemon(), None);
                    self.compare_external(&l);
                }
                Ok(None) => {
                    self.forget_external();
                    // Only the missing table is reported (FR-REC-8).
                    self.status_dirty |= replace_findings(&mut self.nft_findings.external, Vec::new());
                    if !self.condition_active(Code::ExternalRulesetMissing) {
                        warn!(
                            "external firewall mode: table inet {} is missing; load `export-nft` output",
                            nft::TABLE
                        );
                    }
                    self.condition(
                        Code::ExternalRulesetMissing,
                        Object::daemon(),
                        Some((
                            format!("external firewall mode: table inet {} is not loaded", nft::TABLE),
                            format!(
                                "Load the ruleset PolyWAN derives: polywan export-nft > /etc/nftables.d/polywan.nft, then load it with nft -f (or include it in your firewall's configuration). Why: in external firewall mode the administrator loads table inet {}; until it is present, marking, NAT and the kill switch's filter are missing, so PolyWAN's guarantees do not hold.",
                                nft::TABLE
                            ),
                        )),
                    );
                }
                Err(e) => {
                    self.forget_external();
                    warn!("nftables listing failed: {e}");
                }
            }
            return;
        }
        match listing {
            Ok(listing) => {
                // The structure against the listing recorded after the last
                // replacement, the runtime sets' elements against the
                // desired ones (FR-REC-6, design D10).
                let differs = match (&listing, &self.nft_listing, &self.nft_applied) {
                    (None, _, _) => true,
                    (Some(l), Some(recorded), applied) => {
                        let now = state::boottime_ms().unwrap_or(u64::MAX);
                        // The kernel following a rename or a deletion in the
                        // flowtable's devices is no third party's change: the
                        // objects' change for it follows (FR-DISC-1; design
                        // note 12, "The takeover barrier").
                        let followed = || {
                            let incarnations = applied.as_ref().and_then(|(t, _)| t.flowtable.as_ref());
                            let followed = names.zip(incarnations).is_some_and(|(n, f)| {
                                nftctl::devices_followed(&l.structure, &recorded.structure, &f.incarnations, n)
                            });
                            if followed {
                                debug!(
                                    "the flowtable lists the devices it hooked under their current names: the kernel's doing"
                                );
                            }
                            followed
                        };
                        (l.structure != recorded.structure && !followed())
                            || applied
                                .as_ref()
                                .is_some_and(|(t, _)| !nftctl::element_drift(t, &l.elements, now).is_empty())
                    }
                    (Some(_), None, _) => false,
                };
                let mut held = false;
                if differs && self.nft_applied.is_some() {
                    warn!("the nftables table is missing or was changed by a third party; it will be replaced");
                    held = self.table_tampered();
                }
                self.nft_missing = !held && (differs || self.nft_listing.is_none());
            }
            Err(e) => warn!("nftables listing failed: {e}"),
        }
    }

    /// Raises (`texts`: summary and detail) or ends (`None`) the State
    /// task's own degraded finding of `code` about `object`; its lifecycle
    /// event and the status follow (the overall status is derived from the
    /// findings at publication, FR-API-7).
    fn condition(&mut self, code: Code, object: Object, texts: Option<(String, String)>) {
        let found = texts.and_then(|(summary, detail)| {
            logged(Finding::new(
                code,
                Severity::Degraded,
                object.clone(),
                summary,
                detail,
                events::now_rfc3339(),
            ))
        });
        self.conditions_of(code, found.into_iter().collect(), Some(&object));
    }

    /// Replaces the State task's own findings of `code`: those about
    /// `only` when given, all of the code otherwise.
    fn conditions_of(&mut self, code: Code, found: Vec<Finding>, only: Option<&Object>) {
        let mut new: Vec<Finding> = self
            .conditions
            .iter()
            .filter(|f| f.code() != code || only.is_some_and(|o| f.object() != o))
            .cloned()
            .chain(found)
            .collect();
        new.sort_by(|a, b| (a.code(), a.object()).cmp(&(b.code(), b.object())));
        self.status_dirty |= replace_findings(&mut self.conditions, new);
    }

    /// The Router Advertisement listener's availability (FR-DISC-5).
    fn advertisements(&mut self, error: Option<String>) {
        if let Some(e) = &error {
            warn!("Router Advertisements cannot be observed: {e}; retrying every 30 s");
        }
        let found = error.and_then(|e| {
            logged(Finding::new(
                Code::RaObservationUnavailable,
                Severity::Warning,
                Object::daemon(),
                "Router Advertisements cannot be observed: changes of advertised default routes are found late",
                format!(
                    "Check that PolyWAN may open a raw ICMPv6 socket (it runs as root with CAP_NET_RAW; a seccomp or SELinux policy can refuse it); PolyWAN tries again every 30 s. Why: the socket failed ({e}), so changes of advertised default routes that the kernel does not notify are found only by the full reconciliations, every few minutes."
                ),
                events::now_rfc3339(),
            ))
        });
        self.conditions_of(Code::RaObservationUnavailable, found.into_iter().collect(), None);
    }

    /// Whether a finding of `code` of the State task's own is active.
    fn condition_active(&self, code: Code) -> bool {
        self.conditions.iter().any(|f| f.code() == code)
    }

    /// The devices below the configured interfaces on the observed system,
    /// the PPP devices as the last read identified them (FR-CT-2, night
    /// decision 26): a configured PPP device not read yet has nothing below
    /// it until it is. A reload identifies its proposed configuration's
    /// own (`worker::ReloadContext`).
    fn devices_below(&self) -> BTreeMap<String, Vec<crate::offload::eligible::Below>> {
        let names = nft::Snapshot::of(&self.cfg, &self.identification);
        let configured = crate::offload::Runtime::ppp_configured(&names, &self.system.links);
        let nm = self.managers.network_manager.as_ref().and_then(|n| n.ppp.as_ref());
        let ppp = self.offload.ppp_identities(&configured, nm);
        let inputs = crate::offload::eligible::Inputs {
            links: &self.system.links,
            ppp: &ppp,
            pppoe_devices: &self.offload.pppoe_sessions,
            bridge_vlans: &self.system.bridge_vlans,
        };
        checks::below_configured(&self.cfg, &self.identification, &inputs)
    }

    /// The `foreign_flowtable` reason from a flowtable listing, against the
    /// running configuration (FR-CT-2): raised by any inspection, cleared
    /// only by a full reconciliation's (`full`).
    fn record_flowtables(&mut self, listing: &std::result::Result<serde_json::Value, String>, full: bool) {
        match listing {
            Ok(r) => {
                // Only another program's flowtable is compared with the
                // devices below (most rulesets have none).
                let own = format!("inet {} {}", nft::TABLE, nft::FLOWTABLE);
                let below = if nftctl::flowtable_devices(r).iter().any(|(ft, _)| *ft != own) {
                    self.devices_below()
                } else {
                    BTreeMap::new()
                };
                let found = checks::flowtables(r, &self.cfg, &self.identification, &below);
                let since = events::now_rfc3339();
                let mut matched: Vec<Finding> = Vec::new();
                for d in found
                    .items
                    .iter()
                    .filter(|d| d.code == Code::ForeignFlowtable && d.is_error())
                {
                    if matched.iter().any(|f| *f.object() == d.object) {
                        continue;
                    }
                    matched.extend(logged(Finding::new(
                        Code::ForeignFlowtable,
                        Severity::Degraded,
                        d.object.clone(),
                        d.summary().to_owned(),
                        d.detail().to_owned(),
                        since.clone(),
                    )));
                }
                if !found.has_errors() {
                    if full {
                        self.conditions_of(Code::ForeignFlowtable, Vec::new(), None);
                        self.offload_reason(Code::ForeignFlowtable, false);
                    }
                } else {
                    for e in found.errors() {
                        error!("{e}");
                    }
                    // Only a full inspection's clears a flowtable's finding
                    // (FR-CT-2).
                    if full {
                        self.conditions_of(Code::ForeignFlowtable, matched, None);
                    } else {
                        for f in matched {
                            let object = f.object().clone();
                            self.conditions_of(Code::ForeignFlowtable, vec![f], Some(&object));
                        }
                    }
                    // FR-OFL-7: suspended while the reason holds.
                    self.offload_reason(Code::ForeignFlowtable, true);
                }
            }
            // A failed inspection is reported and never clears the reason.
            Err(e) => {
                error!("flowtable inspection failed: {e}");
                let found = logged(Finding::new(
                    Code::FlowtableInspectionFailed,
                    Severity::Warning,
                    Object::daemon(),
                    "the flowtables of other programs could not be inspected",
                    "Check the log (journalctl -u polywan) for the nft error, and that firewall.nft_path runs nft; PolyWAN inspects again at each change of the ruleset and at each full reconciliation. Why: until an inspection succeeds, a flowtable of another program that accelerates a configured interface past PolyWAN's line choice and kill switch would go unnoticed.",
                    events::now_rfc3339(),
                ));
                self.conditions_of(Code::FlowtableInspectionFailed, found.into_iter().collect(), None);
                return;
            }
        }
        self.conditions_of(Code::FlowtableInspectionFailed, Vec::new(), None);
    }

    /// FR-SYS-3: an IPv6 path with `gateway = "auto"` still without a
    /// discovered gateway after the delay, with the likely causes.
    fn gateway_missing(&mut self, key: PathKey, interface: &str, delay: &str, causes: &str) {
        // The gateway may have arrived while the causes were read.
        if !self
            .paths
            .get(&key)
            .is_some_and(|p| p.gateway_wait.is_some_and(|(_, warned)| warned))
        {
            return;
        }
        let Some(u) = self.cfg.uplink(key.uplink) else {
            return;
        };
        let found = logged(Finding::new(
            Code::Ipv6GatewayMissing,
            Severity::Warning,
            Object::path(&u.name, key.family),
            format!(
                "uplink {} has no IPv6 default route on {interface} after {delay}",
                u.name
            ),
            format!(
                "Set a static gateway for the uplink's ipv6 path, or make Router Advertisements reach {interface}: {causes}. Why: the path uses gateway = \"auto\", and no IPv6 default route was discovered {delay} after startup or after its link came up, so the path cannot become ready."
            ),
            events::now_rfc3339(),
        ));
        let object = Object::path(&u.name, key.family);
        self.conditions_of(Code::Ipv6GatewayMissing, found.into_iter().collect(), Some(&object));
    }

    /// The names external mode compares the loaded table with: the
    /// identification's, and for a block identified by `permanent_mac`
    /// without a device the name it last had, so that the administrator's
    /// export keeps naming a line while its adapter is unplugged (Fable
    /// PK12A-F3).
    fn external_snapshot(&self) -> nft::Snapshot {
        use crate::config::Identity;
        let mut snapshot = nft::Snapshot::of(&self.cfg, &self.identification);
        let last = |i: &Identity| match i {
            Identity::PermanentMac(m) => self.last_name(&m.to_string()).map(str::to_owned),
            Identity::Interface(_) => None,
        };
        for u in &self.cfg.uplinks {
            if !snapshot.uplinks.contains_key(&u.id)
                && let Some(n) = last(&u.identity)
            {
                snapshot.uplinks.insert(u.id, n);
            }
        }
        for (k, d) in self.cfg.downlinks.iter().enumerate() {
            if !snapshot.downlinks.contains_key(&k)
                && let Some(n) = last(&d.identity)
            {
                snapshot.downlinks.insert(k, n);
            }
        }
        snapshot
    }

    /// The last name of permanent address `mac`: owed, being written, or
    /// recorded (Fable PK12A-F12).
    fn last_name(&self, mac: &str) -> Option<&str> {
        self.names_owed
            .last_names
            .get(mac)
            .or_else(|| self.names_flight.as_ref().and_then(|(_, n)| n.last_names.get(mac)))
            .or_else(|| self.manifest.last_names.get(mac))
            .map(String::as_str)
    }

    /// The names the table is generated with: the identification's; in
    /// external mode, with the last names of absent devices identified by
    /// `permanent_mac`, so that the derivation equals the administrator's
    /// export while a device is merely absent and differs on a rename
    /// (Fable PK12A-F8).
    fn table_names(&self) -> nft::Snapshot {
        if self.cfg.firewall.mode == FirewallMode::External {
            self.external_snapshot()
        } else {
            nft::Snapshot::of(&self.cfg, &self.identification)
        }
    }

    /// External mode's comparison of the loaded table with the derivation
    /// (FR-FW-2, FR-KS-8, design D11).
    fn compare_external(&mut self, l: &nftctl::Listing) {
        // The table compared carries the derived transports (the export
        // writes them, `observed_snapshot`).
        let snapshot = self.external_snapshot();
        let transports = external::transports_differ(&self.nft_table, l, now_ms());
        let found = external::compare(&self.cfg, &snapshot, &self.nft_table, &l.structure, transports);
        let since = events::now_rfc3339();
        let findings: Vec<Finding> = if found.is_empty() {
            self.external_lapsed = None;
            self.external_matched = Some((
                self.nft_table.clone(),
                external::assigned(&l.structure, self.cfg.routing.fwmark_mask),
            ));
            // A recovery held while the table was unknown.
            self.schedule_recovery(false);
            Vec::new()
        } else {
            self.forget_external();
            logged(Finding::new(
                Code::ExternalRulesetMismatch,
                Severity::Degraded,
                Object::daemon(),
                external::SUMMARY,
                external::detail(&found),
                since,
            ))
            .into_iter()
            .collect()
        };
        self.status_dirty |= replace_findings(&mut self.nft_findings.external, findings);
    }

    /// Another program changed nftables: offload retires (FR-OFL-5), and
    /// the scanner's verdict follows within 1 s (FR-OFL-8, FR-CT-4's zones,
    /// Codex PK11B-T47).
    fn foreign_ruleset_changed(&mut self) {
        self.offload_event(Cause::Ruleset);
        self.foreign_changes += 1;
        self.inspect_nft(false);
    }

    /// The offload scanner over a ruleset listing and its other sources
    /// (FR-OFL-7, FR-OFL-8, FR-CT-4): the findings the status shows and
    /// offload's reasons; a failed listing keeps both.
    fn record_scan(
        &mut self,
        ruleset: &std::result::Result<serde_json::Value, String>,
        sources: Option<nftctl::ScanSources>,
    ) {
        use crate::offload::scan;
        use crate::offload::state::Reason;
        let (Ok(r), Some(s)) = (ruleset, sources) else {
            return;
        };
        let names = nft::Snapshot::of(&self.cfg, &self.identification);
        let field = self.cfg.routing.fwmark_mask.mask();
        let marks: Vec<u32> = self.overlays.own_marks(field).into_iter().map(|(_, v, _)| v).collect();
        let plan = self.offload.plan.as_ref();
        let scope = crate::offload::scan_scope(&names, plan, &self.system.links, marks, field);
        let mut found = scan::scan(
            &scan::Inputs {
                ruleset: Some(r),
                sets: &s.sets,
                nft_saved: &s.nft_saved,
                nft_kernel: &s.nft_kernel,
                legacy: &s.legacy,
                ebtables: &s.ebtables,
            },
            &scope,
        );
        // What a source this reading missed showed before stands.
        let unseen = |f: &scan::Found| {
            s.failed
                .iter()
                .any(|p| f.place.starts_with(&format!("{p} ")) || f.place == *p)
        };
        let kept: Vec<scan::Found> = self.scan_found.iter().filter(|f| unseen(f)).cloned().collect();
        for f in kept {
            if !found.contains(&f) {
                found.push(f);
            }
        }
        self.scan_found.clone_from(&found);
        let offload = plan.is_some_and(|p| p.inactive.is_none());
        let since = events::now_rfc3339();
        let findings = checks::offload_scan(&found, self.cfg.routing.flow_offload, offload).status_findings(&since);
        self.status_dirty |= replace_findings(&mut self.nft_findings.scan, findings);
        let rt = &mut self.offload;
        let reasons: BTreeSet<Reason> = found
            .iter()
            .filter(|f| f.code != Code::ConntrackZoneUnsupported)
            .map(|f| Reason {
                code: f.code,
                // Per bridge or per interface where the code says so.
                interface: matches!(f.code, Code::OffloadBridgeFilter | Code::OffloadConntrackZone)
                    .then(|| f.interface.clone())
                    .flatten(),
            })
            .collect();
        let held: Vec<Reason> = rt
            .state
            .reasons()
            .keys()
            .filter(|r| SCANNED.contains(&r.code) && !tc_reason(r) && !reasons.contains(r))
            .cloned()
            .collect();
        let mut changed = false;
        for r in held {
            changed |= rt.state.set(r, false, &since);
        }
        for r in reasons {
            changed |= rt.state.set(r, true, &since);
        }
        rt.scanned = Some(scope);
        self.dirty |= changed || offload;
    }

    /// Other software's writers of PolyWAN's labels and marks, from a
    /// ruleset listing (FR-CT-6, FR-ROUTE-10); a failed listing keeps
    /// what is shown.
    fn record_writers(&mut self, ruleset: &std::result::Result<serde_json::Value, String>) {
        match ruleset {
            Ok(r) => {
                let since = events::now_rfc3339();
                let found = writer_findings(&checks::writers(r, &self.cfg), &since);
                self.status_dirty |= replace_findings(&mut self.nft_findings.writers, found);
                self.record_sip(r, &since);
            }
            Err(e) => warn!("nftables ruleset listing failed: {e}"),
        }
    }

    /// FR-UDP-5's SIP helper assignments, from a ruleset listing: those of
    /// iptables-nft are read with its own listing, which a CT target asks
    /// for; while it cannot be read, what was found stays.
    fn record_sip(&mut self, ruleset: &serde_json::Value, since: &str) {
        let sip = if self.cfg.udp_recovery_on() {
            nftscan::sip_helpers(ruleset, &self.identification.downlink_names())
        } else {
            nftscan::SipHelpers::default()
        };
        let found = checks::sip_helper(&sip.rules, &[]).status_findings(since);
        self.status_dirty |= replace_findings(&mut self.nft_findings.sip, found);
        if sip.xt_ct.is_empty() {
            self.sip_flight = None;
            self.status_dirty |= replace_findings(&mut self.nft_findings.sip_iptables, Vec::new());
            return;
        }
        if self.sip_flight.is_some() {
            return;
        }
        let seq = self.next_seq();
        self.lanes.iptables_raw(seq, sip.xt_ct);
        self.sip_flight = Some(seq);
    }

    fn iptables_read(&mut self, seq: u64, saved: std::result::Result<Vec<(Family, String)>, String>) {
        if self.sip_flight.take_if(|s| *s == seq).is_none() {
            return;
        }
        match saved {
            Ok(saved) => {
                let rules = nftscan::iptables_sip(&saved, &self.identification.downlink_names());
                let since = events::now_rfc3339();
                let found = checks::sip_helper(&[], &rules).status_findings(&since);
                self.status_dirty |= replace_findings(&mut self.nft_findings.sip_iptables, found);
            }
            Err(e) => debug!("iptables-nft's helper assignments not read: {e}"),
        }
    }

    /// Whether the counters are read: FR-FW-7's need downlinks, FR-KS-6's
    /// the kill switch.
    fn counters_wanted(&self) -> bool {
        !self.cfg.downlinks.is_empty() || self.cfg.routing.overlay_kill_switch
    }

    /// Queues a reading of the counters, with the chains while FR-FW-7's
    /// finding is raised or about to be.
    fn read_counters(&mut self) {
        self.next_counters = Instant::now() + forwarding::READ_EVERY;
        if self.counters_flight.is_some() || !self.counters_wanted() {
            return;
        }
        // A reading during a replacement could list the counters before it
        // and arrive after it (Codex PK11A-R12): it follows the completion.
        if self.nft_flight.as_ref().is_some_and(|f| f.replace || f.offload_only) {
            self.counters_after = true;
            return;
        }
        let seq = self.next_seq();
        let job = InspectJob::Counters {
            seq,
            nft: self.cfg.firewall.nft_path.clone(),
            chains: self.forward_watch.suspect(),
            record: self.cfg.routing.overlay_kill_switch,
        };
        match self.lanes.inspect(job) {
            Ok(()) => {
                self.counters_flight = Some((seq, self.replacements_dispatched, self.offload_changes_dispatched));
            }
            Err(Lost::Full) => {}
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn counters_read(
        &mut self,
        seq: u64,
        counters: std::result::Result<serde_json::Value, String>,
        chains: Option<std::result::Result<serde_json::Value, String>>,
    ) {
        let Some((_, replacements, offload_changes)) = self.counters_flight.take_if(|(s, ..)| *s == seq) else {
            return;
        };
        // A replacement dispatched since may have reset the counters while
        // they were listed: the next reading.
        if replacements != self.replacements_dispatched {
            return debug!("counters listed across a replacement: discarded");
        }
        match chains {
            Some(Ok(c)) => self.forward_chains = nftscan::forward_chains(&c),
            Some(Err(e)) => debug!("nftables chains listing failed: {e}"),
            None => {}
        }
        let listing = match counters {
            Ok(v) => v,
            // No table yet, or one being replaced: the next reading.
            Err(e) => return debug!("nftables counters listing failed: {e}"),
        };
        let packets = forwarding::packets(&listing);
        let now = now_ms();
        let paths = &self.paths;
        let up = |f: Family| {
            paths
                .iter()
                .any(|(k, p)| k.family == f && p.machine.state() == health::State::Up)
        };
        self.forward_watch.read(now, &forwarding::counts(&packets), up);
        self.rejections.read(now, &packets);
        // Failure counters re-created meanwhile: the next reading.
        if offload_changes == self.offload_changes_dispatched {
            self.evidence_failures(now, &packets);
        }
        if self.cfg.routing.overlay_kill_switch {
            // FR-MET-2's totals from the start (M2), by the epoch of the
            // table the reading listed.
            let named: BTreeMap<String, u64> = packets
                .iter()
                .filter(|(n, _)| nft::parse_kill_switch_counter(n).is_some() || nft::parse_local_counter(n).is_some())
                .map(|(n, v)| (n.clone(), *v))
                .collect();
            let mut totals = self.totals();
            for (name, n) in totals.kill_switch.read(replacements, named) {
                if let Some((stage, ..)) = nft::parse_kill_switch_counter(&name) {
                    *totals.kill_switch_stages.entry(stage.title()).or_default() += n;
                }
            }
            drop(totals);
            self.ks.read(std::time::SystemTime::now(), &listing, packets);
        }
        self.refresh_forwarding();
        self.refresh_kill_switch();
        self.refresh_record();
    }

    /// The evidence sets' failed updates in a reading of the counters at
    /// `now` (FR-OFL-4, design note 11 D12), and `offload_evidence_pressure`
    /// when they grow in [`PRESSURE_READINGS`] consecutive readings, until
    /// none for [`PRESSURE_CLEAR_MS`].
    ///
    /// [`PRESSURE_READINGS`]: crate::offload::evidence::PRESSURE_READINGS
    /// [`PRESSURE_CLEAR_MS`]: crate::offload::evidence::PRESSURE_CLEAR_MS
    fn evidence_failures(&mut self, now: u64, packets: &BTreeMap<String, u64>) {
        let rt = &mut self.offload;
        let total = rt.failures.total();
        let changed = rt.failures.read(now, packets);
        let pressure = rt.failures.pressure();
        // The counts are the status's only.
        self.status_dirty |= changed || rt.failures.total() != total;
        if changed {
            if pressure {
                warn!(
                    "new connections stay on the normal path: offload's evidence sets refused updates in {} consecutive readings of the counters",
                    crate::offload::evidence::PRESSURE_READINGS
                );
            }
            self.offload_reason(Code::OffloadEvidencePressure, pressure);
        }
    }

    /// When the next sample of the evidence sets' occupancy and of the
    /// flowtable's connections is due (owner 2026-10-30, design note 11
    /// D12): while PolyWAN's flowtable is applied, [`SAMPLE_EVERY`] after
    /// the last one began, or [`SAMPLE_AGAIN`] after it when a change of the
    /// sets discarded it; never while a sample or a change of the table is
    /// in flight (their completions wake the loop), nor within
    /// [`SAMPLE_SETTLE`] of the last retirement.
    ///
    /// [`SAMPLE_EVERY`]: crate::offload::evidence::SAMPLE_EVERY
    /// [`SAMPLE_AGAIN`]: crate::offload::evidence::SAMPLE_AGAIN
    /// [`SAMPLE_SETTLE`]: crate::offload::evidence::SAMPLE_SETTLE
    fn offload_sample_due(&self) -> Option<Instant> {
        use crate::offload::evidence::{SAMPLE_AGAIN, SAMPLE_EVERY};
        let rt = &self.offload;
        self.nft_applied.as_ref()?.0.flowtable.as_ref()?;
        if rt.sample_flight.is_some() || self.nft_flight.is_some() {
            return None;
        }
        let due = match rt.sample_began {
            None => Instant::now(),
            Some(t) if rt.sample.is_some() => t + SAMPLE_EVERY,
            Some(t) => t + SAMPLE_AGAIN,
        };
        // Never in the second after a retirement: the returned connections
        // enter the new flowtable only at their next packets (FR-API-6).
        let settled = rt
            .retire
            .last_success()
            .map(|t| Instant::from_std(t + crate::offload::evidence::SAMPLE_SETTLE));
        Some(settled.map_or(due, |s| due.max(s)))
    }

    /// Takes a sample of the evidence sets and the flowtable's connections
    /// when one is due.
    fn offload_sample(&mut self) {
        if self.offload_sample_due().is_none_or(|at| at > Instant::now()) {
            return;
        }
        let Some(ft) = self.nft_applied.as_ref().and_then(|(t, _)| t.flowtable.as_ref()) else {
            return;
        };
        self.offload.evidence_sets.refresh(ft);
        let sets = self
            .offload
            .evidence_sets
            .of(ft)
            .iter()
            .map(|e| e.name.clone())
            .collect();
        let seq = self.next_seq();
        let rt = &mut self.offload;
        rt.sample_flight = Some((seq, rt.sets_changes));
        rt.sample_began = Some(Instant::now());
        self.lanes.offload_sample(seq, sets);
    }

    fn offload_sampled(&mut self, seq: u64, sample: crate::offload::evidence::Sample) {
        let rt = &mut self.offload;
        let Some((_, changes)) = rt.sample_flight.take_if(|(s, _)| *s == seq) else {
            return;
        };
        // A sample spanning a change of the sets is discarded.
        if changes == rt.sets_changes {
            rt.sample = Some(sample);
            self.status_dirty = true;
        }
    }

    /// What classifies the kill switch's rejections (FR-KS-9, FR-KS-12):
    /// the uplinks, their local networks, the declared overlays' known
    /// transports, the marked sockets last read.
    fn record_context(&self) -> crate::record::Context {
        crate::record::Context {
            uplinks: self.record_uplinks(),
            local: self.local.clone(),
            allow_local: self.cfg.routing.overlay_kill_switch_allow_local_network,
            transports: self.overlays.own_marks(self.cfg.routing.fwmark_mask.mask()),
            sockets: self.marked.clone(),
            udp_unreadable: self.udp_unreadable,
            control: self.tailscale.state.as_ref().and_then(|s| {
                let (a, ports) = s.control_address()?;
                Some((self.overlays.tailscale()?.interface.clone(), a, ports))
            }),
            absent: self
                .cfg
                .overlays
                .iter()
                .filter(|o| !self.overlays_routing.contains(&o.interface))
                .map(|o| o.interface.clone())
                .collect(),
            conflicted: self
                .identification
                .conflicted(&self.cfg)
                .0
                .into_iter()
                .filter_map(|(device, id)| Some((device, self.cfg.uplink(id)?.name.clone())))
                .collect(),
        }
    }

    /// The configured uplinks as the record's classification names them.
    fn record_uplinks(&self) -> Vec<crate::record::Uplink> {
        self.cfg
            .uplinks
            .iter()
            .map(|u| crate::record::Uplink {
                id: u.id,
                name: u.name.clone(),
                interface: self.identification.uplink(u.id).unwrap_or_default().to_owned(),
                families: u.families().collect(),
            })
            .collect()
    }

    /// The record's reports (FR-KS-9, FR-KS-12): the undeclared-VPN
    /// events and the local network's findings.
    fn refresh_record(&mut self) {
        let findings = if self.cfg.routing.overlay_kill_switch {
            let cx = self.record_context();
            let wireguard = self
                .overlays
                .current
                .iter()
                .find(|o| o.is_wireguard())
                .map(|o| o.interface.clone());
            let since = events::now_rfc3339();
            let (events, findings) = self.ks.refresh(&cx, wireguard.as_deref(), &since);
            self.status_dirty |= !events.is_empty();
            self.pending_events.extend(events);
            let mut st = self.ks.status(&cx);
            let allow = cx.allow_local;
            st.local_networks = crate::localnet::status(&self.cfg, &self.local, |id| {
                allow
                    .then(|| {
                        Family::ALL
                            .into_iter()
                            .filter_map(|f| self.ks.counter(&nft::local_counter(id, f)))
                            .reduce(|a, b| a + b)
                    })
                    .flatten()
            });
            if st != self.ks_status {
                self.ks_status = st;
                self.status_dirty = true;
            }
            self.refresh_endpoints();
            self.refresh_tailscale();
            findings
        } else {
            self.ks.clear();
            self.ks_status = status::KillSwitchStatus {
                state: "off",
                ..status::KillSwitchStatus::default()
            };
            Vec::new()
        };
        self.status_dirty |= replace_findings(&mut self.nft_findings.local, findings);
    }

    /// FR-OFL-5: whether `firewall.nft_path`'s last writing run committed
    /// under another process than its own, a script running `nft` as its
    /// child: PolyWAN then tells its own changes from other programs' by
    /// counting them only (night decision 12).
    fn nft_path_forks(&mut self, forks: bool) {
        let findings: Vec<Finding> = if forks {
            let path = self.cfg.firewall.nft_path.display().to_string();
            logged(Finding::new(
                Code::NftPathForks,
                Severity::Warning,
                Object::new(ObjectKind::Setting, "firewall.nft_path"),
                format!(
                    "End the script at firewall.nft_path ({path}) with `exec nft \"$@\"`: it runs nft as a separate child process, so PolyWAN tells its own table changes from other programs' only by counting them."
                ),
                "While the script runs, the one change it makes to PolyWAN's table counts as PolyWAN's; a change another program makes at the same moment is found by the count and repaired. With `exec`, nft replaces the script and every change is recognised by its process.".to_owned(),
                events::now_rfc3339(),
            ))
            .into_iter()
            .collect()
        } else {
            Vec::new()
        };
        self.status_dirty |= replace_findings(&mut self.nft_findings.forks, findings);
    }

    /// FR-FW-7's findings from the watch's state.
    fn refresh_forwarding(&mut self) {
        let since = events::now_rfc3339();
        let findings: Vec<Finding> = self
            .forward_watch
            .raised()
            .filter_map(|(k, family)| {
                let name = self.identification.downlink(k)?;
                let (summary, detail) = forwarding::texts(name, family, &self.forward_chains);
                let object = Object {
                    family: Some(family),
                    ..Object::new(ObjectKind::Downlink, name)
                };
                logged(Finding::new(
                    Code::ForwardingBlocked,
                    Severity::Warning,
                    object,
                    summary,
                    detail,
                    since.clone(),
                ))
            })
            .collect();
        self.status_dirty |= replace_findings(&mut self.nft_findings.forwarding, findings);
    }

    /// The kill switch's detections on the system as observed (FR-KS-1,
    /// FR-KS-6), the latter with the rejections of the last 10 minutes.
    fn refresh_kill_switch(&mut self) {
        let since = events::now_rfc3339();
        let mut findings =
            detect::unmanaged_egress(&self.cfg, &self.identification, &self.system).status_findings(&since);
        let now = now_ms();
        let rejections = &self.rejections;
        let families = detect::unmanaged_families(&self.cfg, &self.identification, &self.system, |id, f| {
            rejections.recent(now, id, f)
        });
        for u in &families {
            findings.extend(logged(Finding::new(
                Code::KillSwitchUnmanagedFamily,
                Severity::Degraded,
                u.object(),
                u.summary(),
                u.detail(),
                since.clone(),
            )));
        }
        // IMPL-5: no bootstrap window for 10 minutes without the record.
        if let Some((until, why)) = self.windows.record_missing(now) {
            let path = self.state_dir.file(state::WINDOW);
            let (summary, detail) = crate::bootstrap::record_missing_texts(&path, why, until);
            findings.extend(logged(Finding::new(
                Code::BootstrapRecordMissing,
                Severity::Warning,
                Object::daemon(),
                summary,
                detail,
                since.clone(),
            )));
        }
        self.status_dirty |= replace_findings(&mut self.nft_findings.kill_switch, findings);
    }

    fn count_removal(&mut self, kind: RepairedKind, removed: Removed) {
        if !self.repairs.iter().any(|(k, r)| *k == kind && *r == removed) {
            self.repairs.push((kind, removed.clone()));
        }
        self.removals_seen += 1;
        let o = self.ownership.entry(kind).or_default();
        let now = Instant::now();
        o.removals.push_back(now);
        while o
            .removals
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(300))
        {
            o.removals.pop_front();
        }
        o.clean_reconciliations = 0;
        o.trial = match o.trial {
            // A trial repair was removed again: no more trials until the
            // next full reconciliation.
            _ if o.released.contains(&removed) => Trial::Spent,
            Trial::Spent => Trial::Spent,
            // Another artifact: its own trial 5 s after this removal.
            Trial::Made | Trial::Waiting(_) => Trial::Waiting(now),
        };
        if o.removals.len() > 3 && !o.conflict {
            o.conflict = true;
            o.trial = Trial::Waiting(now);
            warn!(
                kind = kind.as_str(),
                "artifacts removed by a third party more than 3 times in 5 minutes: immediate repairs stop"
            );
            self.conflict_changed(kind, true);
        }
    }

    /// `ownership_conflict` raised or cleared for `kind` (FR-COEX-4).
    fn conflict_changed(&mut self, kind: RepairedKind, active: bool) {
        let kind = kind.as_str();
        let texts = active.then(|| {
            (
                format!("a third party keeps removing PolyWAN's {kind}: immediate repairs are suspended"),
                format!(
                    "Find and stop the program that removes PolyWAN's {kind}: the log shows each repair (journalctl -u polywan). PolyWAN repairs it at each full reconciliation meanwhile. Why: it was removed more than 3 times in 5 minutes, so PolyWAN stopped repairing it at once rather than fight over it; until it stays in place, routing may not follow the configuration."
                ),
            )
        });
        self.condition(Code::OwnershipConflict, Object::new(ObjectKind::Artifact, kind), texts);
    }

    fn immediate_repairs(&self, kind: RepairedKind) -> bool {
        !self.ownership.get(&kind).is_some_and(|o| o.conflict)
    }

    /// Whether a removed rule is repaired at once: its kind is not in
    /// conflict, or the rule is never held (the kill switch's artifacts
    /// while it is on, FR-KS-8; the transition guard, design note 7 D4).
    fn repair_rule_at_once(&self, r: &crate::netlink::msg::ObservedRule) -> bool {
        let kind = self.layout.kind(r.priority);
        self.immediate_repairs(RepairedKind::Rule)
            || kind == Some(RuleKind::TransitionGuard)
            || self.kill_switch_rule(kind)
    }

    /// Whether a rule of `kind` is one of the kill switch's artifacts while
    /// it is on (FR-KS-8).
    fn kill_switch_rule(&self, kind: Option<RuleKind>) -> bool {
        self.cfg.routing.overlay_kill_switch && kind.is_some_and(|k| self.kill_switch_kinds.contains(&k))
    }

    /// Whether repairs of `kind` are held (FR-COEX-4).
    fn held(&self, kind: RepairedKind) -> bool {
        match kind {
            RepairedKind::Rule => !self.held_rules.is_empty(),
            RepairedKind::Route => !self.held_routes.is_empty(),
            RepairedKind::Nftables => self.held_table,
            RepairedKind::Sysctl => false,
        }
    }

    /// FR-COEX-4's trials that are due: the held artifacts of their kind
    /// are let through once. A kind with nothing held makes no trial: it
    /// waits for the next removal (PK7-F10).
    fn trials(&mut self) {
        let now = Instant::now();
        let due: Vec<RepairedKind> = self
            .ownership
            .iter()
            .filter(|(_, o)| o.conflict && matches!(o.trial, Trial::Waiting(t) if now >= t + TRIAL_AFTER))
            .map(|(k, _)| *k)
            .filter(|k| self.held(*k))
            .collect();
        for kind in due {
            info!(kind = kind.as_str(), "trial repair during an ownership conflict");
            let released: Vec<Removed> = match kind {
                RepairedKind::Rule => self.held_rules.drain(..).map(|r| Removed::rule(&r)).collect(),
                RepairedKind::Route => std::mem::take(&mut self.held_routes)
                    .into_iter()
                    .map(|r| Removed::Route(r.key()))
                    .collect(),
                RepairedKind::Nftables => {
                    self.held_table = false;
                    self.nft_missing = true;
                    vec![Removed::Table]
                }
                RepairedKind::Sysctl => Vec::new(),
            };
            if let Some(o) = self.ownership.get_mut(&kind) {
                o.trial = Trial::Made;
                o.released.extend(released);
            }
            self.dirty = true;
        }
    }

    /// When the next trial repair is due: only for a kind with something
    /// held.
    fn next_trial(&self) -> Option<Instant> {
        self.ownership
            .iter()
            .filter(|(k, o)| o.conflict && self.held(**k))
            .filter_map(|(_, o)| match o.trial {
                Trial::Waiting(t) => Some(t + TRIAL_AFTER),
                _ => None,
            })
            .min()
    }

    /// The dump or the inspection of a full reconciliation completed; with
    /// both, the round counts as clean when no third-party removal was
    /// observed since it began (FR-COEX-4, PK7-F9).
    fn full_round_done(&mut self, dump: bool) {
        let Some(round) = self.full_round.as_mut() else { return };
        if dump {
            round.dumped = true;
        } else {
            round.inspected = true;
        }
        if !(round.dumped && round.inspected) {
            return;
        }
        let clean = round.removals == self.removals_seen;
        debug!(
            clean,
            removals = self.removals_seen.saturating_sub(round.removals),
            "full reconciliation round complete"
        );
        self.full_round = None;
        // FR-OFL-9: `offload_retirement_failed` and `offload_install_failed`
        // end at this round's first pass that finds nothing to repair
        // (`nothing_to_do`).
        if clean
            && OWN_FAILURES.iter().any(|c| {
                self.offload
                    .state
                    .reasons()
                    .contains_key(&crate::offload::state::Reason::global(*c))
            })
        {
            self.offload.failed_check = true;
            self.dirty = true;
        }
        let mut cleared = Vec::new();
        for (kind, o) in &mut self.ownership {
            if !o.conflict {
                continue;
            }
            // A full reconciliation repairs, and allows one more trial.
            o.trial = Trial::Waiting(Instant::now());
            o.released.clear();
            if clean {
                o.clean_reconciliations += 1;
                if o.clean_reconciliations >= 2 {
                    o.conflict = false;
                    cleared.push(*kind);
                }
            }
        }
        for kind in cleared {
            info!(kind = kind.as_str(), "ownership conflict cleared");
            self.conflict_changed(kind, false);
        }
    }

    /// FR-DISC-3: a path whose only candidate routes use nexthop groups.
    /// Notification handling (§12.2, FR-COEX-3).
    fn notification(&mut self, message: Message, port: u32, flags: u16) {
        let message = match message {
            Message::Route(m) => m,
            Message::BridgeVlan(v) => {
                self.bridge_vlan_notification(v);
                return;
            }
            other => {
                // FR-OFL-5: another program's nexthop object, before the
                // handler's own filter (design note 11 D6).
                if matches!(other, Message::NewNexthop(_) | Message::DelNexthop(_)) && port != self.own_port {
                    self.offload_event(Cause::ForeignRouting);
                }
                self.nexthop_notification(&other);
                return;
            }
        };
        // A wireless event (WEXT: a Wi-Fi scan's results, an association's
        // IEs) is no device's state: it carries the name, index, type and
        // flags without the addresses, MTU or link information, and the
        // kernel notifies every change PolyWAN follows in the device's own
        // message. Read as a link's state it would drop a `permanent_mac`
        // line's identification, retire offload and churn its paths at
        // every scan (2.0.0's issue #29, Codex PK19-E1).
        if let RouteNetlinkMessage::NewLink(l) = &message
            && crate::netlink::msg::is_wireless_event(l)
        {
            debug!(ifindex = l.header.index, "wireless event ignored");
            return;
        }
        // The bridge's messages about its ports (`AF_BRIDGE`) are no
        // device's whole state (Codex PK11A-R4): never a flush, a VPN
        // link's change nor a new incarnation.
        let bridge_family = matches!(
            &message,
            RouteNetlinkMessage::NewLink(l) | RouteNetlinkMessage::SetLink(l) | RouteNetlinkMessage::DelLink(l)
                if l.header.interface_family == netlink_packet_route::AddressFamily::Bridge
        );
        self.offload_trigger(&message, port, bridge_family);
        self.ppp_trigger(&message);
        let removed_rule = match &message {
            RouteNetlinkMessage::DelRule(r) => crate::netlink::msg::ObservedRule::parse(r)
                .filter(|o| reconcile::is_own_rule(o, self.layout, self.protocol)),
            _ => None,
        };
        let mut removed_route = None;
        // A link deleted or set down, or an IPv4 address removed: its
        // index, read against the view before the message is applied.
        let flushed = match &message {
            _ if bridge_family => None,
            RouteNetlinkMessage::DelLink(l) => Some(l.header.index),
            RouteNetlinkMessage::NewLink(l) => {
                let i = l.header.index;
                let down = !l.header.flags.contains(netlink_packet_route::link::LinkFlags::Up);
                (down && self.system.links.get(&i).is_some_and(|o| o.up)).then_some(i)
            }
            RouteNetlinkMessage::DelAddress(a) if a.header.family == netlink_packet_route::AddressFamily::Inet => {
                Some(a.header.index)
            }
            _ => None,
        };
        // A link notification of a VPN-type interface the view knows, or its
        // deletion (FR-ROUTE-9, §12.2): the kernel changes its routes' flags
        // on carrier and operational-state changes (IPv6 follows the
        // operational state, PK9-F41), and removes its IPv4 routes when it
        // goes down, without notifications. A device that just appeared
        // holds no route yet (PK9-F40).
        let vpn_link = match &message {
            _ if bridge_family => false,
            RouteNetlinkMessage::NewLink(l) => {
                self.system.links.contains_key(&l.header.index)
                    && crate::netlink::msg::ObservedLink::parse(l)
                        .is_some_and(|l| crate::vpn::vpn_interface(&self.cfg, &self.identification, &l))
            }
            RouteNetlinkMessage::DelLink(l) => self
                .system
                .links
                .get(&l.header.index)
                .is_some_and(|l| crate::vpn::vpn_interface(&self.cfg, &self.identification, l)),
            _ => false,
        };
        let change = match &message {
            RouteNetlinkMessage::NewRoute(r) | RouteNetlinkMessage::DelRoute(r) => {
                let deleted = matches!(message, RouteNetlinkMessage::DelRoute(_));
                match crate::netlink::msg::ObservedRoute::parse(r) {
                    Some(r) if deleted && crate::test_hooks::hidden_deletion(r.family, r.table) => Change::None,
                    Some(r) => {
                        // Against the view before the notification is
                        // applied: which entries a replacement may have
                        // dropped, whether a deletion matches an entry.
                        if let Some(table) = self.system.stale_after(&self.scope, &r, deleted, flags) {
                            self.reread.insert(table);
                        }
                        if deleted && reconcile::is_own_route(&r, self.layout, self.protocol) {
                            removed_route = Some((r.key(), r.as_planned()));
                        }
                        // A WireGuard overlay's routes or table: its device
                        // is read again (design note 9 D5).
                        self.overlays.touch_route(&r);
                        self.system.apply_route(&self.scope, r, deleted)
                    }
                    None => Change::None,
                }
            }
            _ => self.system.apply(&self.scope, &message),
        };
        if let Change::Link(i) = &change {
            debug!(ifindex = i, "link changed");
        }
        // A deleted link ends its device's incarnation (PK9-R3).
        if let RouteNetlinkMessage::DelLink(l) = &message
            && !bridge_family
        {
            self.overlays.new_incarnation(l.header.index);
            // Also when the identification sees no change (a device
            // recreated with its index across an overrun, Fable PK12A-F18).
            for g in self.gateways.values_mut() {
                if g.last_on(l.header.index) {
                    g.new_incarnation();
                }
            }
        }
        // A WireGuard overlay's link, or another program's rule (D5, PK9-F14).
        match &change {
            Change::Link(i) => self.overlays.touch_link(&self.system, Some(*i)),
            Change::Rule { .. } if port != self.own_port => self.overlays.touch_link(&self.system, None),
            _ => {}
        }
        // The kernel deletes a device's IPv4 routes without notifying them
        // when the device goes, goes down or loses its IPv4 addresses: the
        // tables of the view's routes through it are read again.
        if let Some(i) = flushed {
            let tables: BTreeSet<(Family, u32)> = self
                .system
                .routes
                .values()
                .filter(|r| r.nexthops.iter().any(|h| h.ifindex == i))
                .map(|r| (r.family, r.table))
                .collect();
            self.reread.extend(tables);
        }
        if vpn_link {
            for f in Family::ALL {
                self.reread.insert((f, crate::netlink::msg::TABLE_MAIN));
                self.reread.insert((f, self.layout.vpn_default_table()));
            }
        }
        let third_party = port != 0 && port != self.own_port;
        if third_party && let Some(r) = removed_rule {
            warn!(
                kind = "rules",
                port,
                priority = r.priority,
                "PolyWAN artifact removed by a third party"
            );
            self.count_removal(RepairedKind::Rule, Removed::rule(&r));
            let kind = self.layout.kind(r.priority);
            if self.kill_switch_rule(kind) {
                self.kill_switch_compromised();
            }
            if !self.repair_rule_at_once(&r) {
                self.held_rules.push(r);
            }
        }
        if third_party && let Some((key, route)) = removed_route {
            warn!(
                kind = "routes",
                port,
                table = key.1,
                "PolyWAN artifact removed by a third party"
            );
            self.count_removal(RepairedKind::Route, Removed::Route(key));
            if !self.immediate_repairs(RepairedKind::Route)
                && let Some(route) = route
            {
                self.held_routes.push(route);
            }
        }
        // The identification first: what follows reads it (FR-DISC-1,
        // Fable PK12-F2). The previous one still attributes a deleted
        // device (`uplink_on` reads the paths' last discovered index). An
        // address changes no match, only, on a VLAN device, the devices a
        // port's block should name instead (FR-CFG-12).
        let previous = match change {
            Change::Link(_) => Some(self.identify()),
            Change::Address(i)
                if !self.identification.ports.is_empty()
                    && self
                        .system
                        .links
                        .get(&i)
                        .is_some_and(crate::identify::may_be_named_instead) =>
            {
                Some(self.identify())
            }
            _ => None,
        };
        // Routes of main through an uplink are kept or not by the uplinks'
        // indexes: a change of them re-reads main (PK9-F21).
        if matches!(change, Change::Link(_)) && self.scope.resolve(&self.system.links) {
            self.reread_main();
        }
        match change {
            Change::Link(i) | Change::Address(i) => {
                let attributed = previous.flatten().and_then(|p| p.uplink_on(i));
                if let Some(u) = self.uplink_on(i).or(attributed) {
                    for f in Family::ALL {
                        self.reread.insert((f, self.layout.balancing_table()));
                        self.reread.insert((f, self.layout.path_table(u)));
                        for t in &self.cfg.routing.discovery_tables {
                            self.reread.insert((f, *t));
                        }
                    }
                }
                self.dirty = true;
            }
            Change::Route { .. } | Change::Rule { .. } | Change::Nexthop { .. } => self.dirty = true,
            Change::None => {}
        }
    }

    /// FR-OFL-5's triggers in a routing notification (design note 11 D6),
    /// read before any relevance filter and against the view before the
    /// message is applied: a route or rule of another program (any table,
    /// both families; PolyWAN's own are covered by its batch's
    /// completion); a link change in a listed stack that affects
    /// forwarding (operational state, master, MTU, address, name; a device
    /// appearing or going), and the bridge's own messages about a listed
    /// port (its STP state among them, which the port's own message does
    /// not carry: Codex's note on `br_root_port_block`).
    fn offload_trigger(&mut self, m: &RouteNetlinkMessage, port: u32, bridge_family: bool) {
        let cause = match m {
            RouteNetlinkMessage::NewRoute(_)
            | RouteNetlinkMessage::DelRoute(_)
            | RouteNetlinkMessage::NewRule(_)
            | RouteNetlinkMessage::DelRule(_)
                if port != self.own_port =>
            {
                Some(Cause::ForeignRouting)
            }
            // The bridge's VLAN API notifies a port's VLANs as RTM_SETLINK
            // (Fable PK11C-F1).
            RouteNetlinkMessage::SetLink(l) if bridge_family => self
                .system
                .links
                .get(&l.header.index)
                .is_some_and(|o| self.offload_listed(&o.name))
                .then_some(Cause::Link),
            RouteNetlinkMessage::NewLink(l) | RouteNetlinkMessage::DelLink(l) => {
                let old = self.system.links.get(&l.header.index);
                let new = (matches!(m, RouteNetlinkMessage::NewLink(_)) && !bridge_family)
                    .then(|| crate::netlink::msg::ObservedLink::parse(l))
                    .flatten();
                let listed = old.is_some_and(|o| self.offload_listed(&o.name))
                    || new.as_ref().is_some_and(|n| self.offload_listed(&n.name));
                let changed = bridge_family
                    || match (old, &new) {
                        (Some(o), Some(n)) => crate::offload::link_retires(o, n),
                        _ => true,
                    };
                (listed && changed).then_some(Cause::Link)
            }
            _ => None,
        };
        if let Some(c) = cause {
            self.offload_event(c);
        }
    }

    /// A bridge's VLAN notification (FR-OFL-3, FR-OFL-5; Codex PK11B-T86,
    /// T87): the device's VLANs in the view, which its bridge's eligibility
    /// reads, and while offload runs a retirement when the device or its
    /// bridge is listed: a VLAN's option (`state blocking`) changes
    /// forwarding with nothing else notified, and a connection the
    /// flowtable sends to the port directly would keep bypassing it.
    fn bridge_vlan_notification(&mut self, v: crate::netlink::msg::BridgeVlanMessage) {
        let listed = |i: u32| self.system.links.get(&i).is_some_and(|l| self.offload_listed(&l.name));
        let master = self.system.links.get(&v.index).and_then(|l| l.stack.master);
        if listed(v.index) || master.is_some_and(listed) {
            self.offload_event(Cause::Link);
        }
        if !matches!(
            self.system.apply_message(&self.scope, &Message::BridgeVlan(v)),
            Change::None
        ) {
            self.dirty = true;
        }
    }

    /// FR-OFL-3: a link or address change of a PPP device identifies the
    /// PPP devices again, NetworkManager's view read again with them (a pid
    /// file written late, a line coming up).
    fn ppp_trigger(&mut self, m: &RouteNetlinkMessage) {
        let ppp = |i: u32| self.system.links.get(&i).is_some_and(|l| l.ppp);
        let due = match m {
            RouteNetlinkMessage::NewLink(l) | RouteNetlinkMessage::DelLink(l) => {
                ppp(l.header.index) || crate::netlink::msg::ObservedLink::parse(l).is_some_and(|n| n.ppp)
            }
            RouteNetlinkMessage::NewAddress(a) | RouteNetlinkMessage::DelAddress(a) => ppp(a.header.index),
            _ => false,
        };
        if due {
            self.offload.read_due = true;
            self.dirty = true;
            if let Some(r) = &self.managers_reader {
                r.ask();
            }
        }
    }

    /// The table applied and the one being applied.
    fn nft_tables(&self) -> impl Iterator<Item = &nft::Table> {
        self.nft_applied
            .iter()
            .map(|(t, _)| &**t)
            .chain(self.nft_flight.iter().map(|f| &*f.table))
    }

    /// Whether a device is in the flowtable applied or being applied.
    fn offload_listed(&self, name: &str) -> bool {
        self.nft_tables()
            .filter_map(|t| t.flowtable.as_ref())
            .any(|f| f.devices.iter().any(|d| d == name))
    }

    /// What the neighbour subscription forwards (FR-OFL-5, design note 11
    /// D6, owner O2), only the watched devices' entries: a different
    /// link-layer address, another port, or an unknown address while the
    /// cache may miss one, retires; a dump's parts fill without retiring,
    /// and its end lets offload install its objects (the first) and
    /// completes the resynchronisation that lost notifications began. The
    /// messages of a subscription ended before are dropped.
    fn neighbours(&mut self, generation: u64, n: crate::netlink::neigh::Neighbours) {
        use crate::netlink::neigh::Neighbours;
        let rt = &mut self.offload;
        if rt.neigh_task.as_ref().is_none_or(|t| t.generation != generation) {
            return;
        }
        let mut retires = false;
        match n {
            // Every loss forgets the cache (Codex PK11A-R32); repeated while
            // the subscription keeps failing, reported once.
            Neighbours::Lost(why) => {
                rt.neigh.reset();
                if !self.neigh_resync {
                    warn!("{why}: offload suspended until the neighbours are read again");
                    self.neigh_resync = true;
                    self.offload_overrun();
                }
            }
            Neighbours::DumpBegins => rt.neigh.dump_begins(),
            // A dump that finds another value than the cache's retires
            // (Codex PK11A-R26).
            // Only the devices watched throughout the dump: one dropped
            // since it began may have changed meanwhile (R33).
            Neighbours::Dump(entries) => {
                for e in entries {
                    if rt.neigh_watched.contains(&e.device()) && rt.neigh.observe(e.clone(), false, true) {
                        debug!(entry = ?e, "a neighbour or forwarding entry retires");
                        retires = true;
                    }
                }
            }
            Neighbours::Synced { watched, complete } => {
                rt.neigh.synced(&rt.neigh_watched, complete);
                // The dump read every device watched now.
                if !watched.is_empty() && watched == rt.neigh_watched {
                    rt.neigh_synced = true;
                }
                if std::mem::take(&mut self.neigh_resync) {
                    self.offload_resync_check();
                }
                self.dirty = true;
            }
            Neighbours::Notifications(entries) => {
                for (e, deleted) in entries {
                    // A device no longer watched: the subscription has not
                    // seen the change yet.
                    if rt.neigh_watched.contains(&e.device()) && rt.neigh.observe(e.clone(), deleted, false) {
                        debug!(entry = ?e, "a neighbour or forwarding entry retires");
                        retires = true;
                    }
                }
            }
        }
        if retires {
            self.offload_event(Cause::Neighbour);
        }
        self.neigh_overflow();
        self.neigh_reseed();
    }

    /// `offload_neighbour_overflow` (FR-OFL-5, owner 2026-10-30): the
    /// watched devices have more live entries than the cache keeps,
    /// reported on the device with the most entries kept.
    fn neigh_overflow(&mut self) {
        let rt = &mut self.offload;
        let Some(device) = rt.neigh.take_overflow_change() else {
            return;
        };
        let device = device.map(|i| {
            self.system
                .links
                .get(&i)
                .map_or_else(|| i.to_string(), |l| l.name.clone())
        });
        if device == rt.neigh_overflow {
            return;
        }
        let since = events::now_rfc3339();
        for (name, present) in [(rt.neigh_overflow.take(), false), (device.clone(), true)] {
            if let Some(name) = name {
                let reason = crate::offload::state::Reason {
                    code: Code::OffloadNeighbourOverflow,
                    interface: Some(name),
                };
                rt.state.set(reason, present, &since);
            }
        }
        if let Some(name) = &device {
            warn!(
                "look for a device that sends from many MAC addresses, limit the addresses {name} learns (fdb_max_learned, Linux 6.8 or later) or set offload = false on it: {name} has more neighbour or forwarding entries than offload keeps, so every address offload does not remember returns accelerated connections to the normal path"
            );
        }
        rt.neigh_overflow = device;
        self.dirty = true;
    }

    /// Asks the subscription for a dump when the cache wants one.
    fn neigh_reseed(&mut self) {
        let rt = &mut self.offload;
        if rt.neigh.take_reseed()
            && let Some(t) = &rt.neigh_task
        {
            t.reseed();
        }
    }

    /// Runs the neighbour subscription while offload can be active
    /// (security review 11a 3b2, I3) and keeps the devices it watches: every
    /// device of an eligible stack, suspended ones included (Fable
    /// PK11A-F29), and of a flowtable installed or being installed. A
    /// subscription that starts begins with an empty cache, and offload's
    /// objects wait for its first dump (Codex PK11A-R19).
    fn neigh_follow(&mut self) {
        let (can_run, watched) = self.offload_watched();
        self.tc_follow(can_run, watched.clone());
        self.xfrm_follow(can_run);
        let tx = self.probe_tx.clone();
        let runtime = self.io.as_ref().map(|io| io.handle().clone());
        let rt = &mut self.offload;
        match (&rt.neigh_task, can_run) {
            (None, true) => {
                let Some(runtime) = runtime else {
                    return;
                };
                rt.neigh_generation += 1;
                let generation = rt.neigh_generation;
                rt.neigh = crate::offload::neigh::Cache::default();
                rt.neigh_synced = false;
                rt.neigh_watched = watched.clone();
                rt.neigh_task = Some(crate::netlink::neigh::Handle::spawn(
                    &runtime,
                    RECEIVE_BUFFER,
                    generation,
                    watched,
                    move |n| {
                        let tx = tx.clone();
                        async move { tx.send(Item::Neighbours(generation, n)).await.is_ok() }
                    },
                ));
            }
            (Some(_), false) => {
                rt.neigh_task = None;
                rt.neigh.reset();
                rt.neigh_synced = false;
                rt.neigh_watched.clear();
                self.neigh_resync = false;
                self.offload_resync_check();
                self.neigh_overflow();
            }
            (Some(t), true) if rt.neigh_watched != watched => {
                t.watch(watched.clone());
                rt.neigh.unwatch(rt.neigh_watched.difference(&watched));
                rt.neigh_watched = watched;
            }
            _ => {}
        }
    }

    /// Whether offload can be active and the devices its subscriptions
    /// watch: every device of an eligible stack, suspended ones included
    /// (Fable PK11A-F29), and of a flowtable installed or being installed.
    fn offload_watched(&self) -> (bool, BTreeSet<u32>) {
        let rt = &self.offload;
        let can_run = rt.plan.as_ref().is_some_and(|p| p.inactive.is_none());
        let mut names: BTreeSet<&str> = self
            .nft_tables()
            .filter_map(|t| t.flowtable.as_ref())
            .flat_map(|f| f.devices.iter().map(String::as_str))
            .collect();
        for i in rt.plan.iter().flat_map(|p| &p.interfaces) {
            if let crate::offload::eligible::Eligibility::Eligible(stack) = &i.eligibility {
                names.extend(stack.iter().map(String::as_str));
            }
        }
        let watched: BTreeSet<u32> = self
            .system
            .links
            .values()
            .filter(|l| names.contains(l.name.as_str()))
            .map(|l| l.index)
            .collect();
        (can_run, watched)
    }

    /// Runs the traffic-control subscription with the neighbours' on the
    /// same devices (FR-OFL-7, owner O7). A device added to the watched
    /// ones is read before offload admits on it, as a new scope is
    /// inspected (Codex PK11B-T46); one removed drops its findings.
    fn tc_follow(&mut self, can_run: bool, watched: BTreeSet<u32>) {
        let tx = self.probe_tx.clone();
        let runtime = self.io.as_ref().map(|io| io.handle().clone());
        let gate = self.tc_gate;
        let rt = &mut self.offload;
        match (&rt.tc_task, can_run) {
            (None, true) => {
                let Some(runtime) = runtime else {
                    return;
                };
                rt.tc_generation += 1;
                let generation = rt.tc_generation;
                rt.tc_synced = false;
                rt.tc_read.clear();
                rt.tc_failed.clear();
                rt.tc_watched = watched.clone();
                rt.tc_task = Some(crate::netlink::tc::Handle::spawn(
                    &runtime,
                    RECEIVE_BUFFER,
                    generation,
                    watched,
                    // No bpf() call before an availability child survived one
                    // in this sandbox (F1): the gate of the last test.
                    gate,
                    move |r| {
                        let tx = tx.clone();
                        async move { tx.send(Item::Tc(generation, r)).await.is_ok() }
                    },
                ));
            }
            (Some(_), false) => {
                rt.tc_task = None;
                rt.tc_synced = false;
                rt.tc_watched.clear();
                rt.tc_read.clear();
                rt.tc_failed.clear();
                self.record_tc(Vec::new());
            }
            (Some(t), true) if rt.tc_watched != watched => {
                t.watch(watched.clone());
                if !watched.is_subset(&rt.tc_watched) {
                    rt.tc_synced = false;
                }
                rt.tc_watched = watched;
            }
            _ => {}
        }
    }

    /// Runs the IPsec subscription with the neighbours' (FR-OFL-5).
    fn xfrm_follow(&mut self, can_run: bool) {
        let tx = self.probe_tx.clone();
        let runtime = self.io.as_ref().map(|io| io.handle().clone());
        let rt = &mut self.offload;
        match (&rt.xfrm_task, can_run) {
            (None, true) => {
                let Some(runtime) = runtime else {
                    return;
                };
                rt.xfrm_generation += 1;
                let generation = rt.xfrm_generation;
                rt.xfrm_ready = false;
                rt.xfrm_task = Some(crate::netlink::xfrm::Handle::spawn(
                    &runtime,
                    RECEIVE_BUFFER,
                    generation,
                    move |x| {
                        let tx = tx.clone();
                        async move { tx.send(Item::Xfrm(generation, x)).await.is_ok() }
                    },
                ));
            }
            (Some(_), false) => {
                rt.xfrm_task = None;
                rt.xfrm_ready = false;
                rt.xfrm_unavailable = false;
                self.offload_ipsec_unfollowed();
            }
            _ => {}
        }
    }

    /// `offload_ipsec_unfollowed` (night decision 28, FR-OFL-5): the
    /// running subscription found no IPsec netlink interface and the last
    /// read of offload's inputs found PF_KEY; a warning, no suspension.
    fn offload_ipsec_unfollowed(&mut self) {
        let rt = &self.offload;
        let present = rt.xfrm_unavailable && rt.pfkey;
        let reason = crate::offload::state::Reason::global(Code::OffloadIpsecUnfollowed);
        if present && !rt.state.reasons().contains_key(&reason) {
            warn!(
                "{}: if IPsec here is set up through PF_KEY (racoon, strongSwan's kernel-pfkey), make xfrm_user available and restart PolyWAN, or set flow_offload = \"off\"; if nothing uses PF_KEY, unload af_key: without xfrm_user offload does not notice tunnels set up through PF_KEY",
                Code::OffloadIpsecUnfollowed.as_str()
            );
        }
        self.offload_reason(Code::OffloadIpsecUnfollowed, present);
    }

    /// What the IPsec subscription forwards: its first answer lets offload
    /// install its objects; a change of an IPsec policy or association, or
    /// a loss of notifications, retires (FR-OFL-5), with the cause `ipsec`;
    /// a failed subscription removes the objects until it is opened again,
    /// whose answer retires as well (Codex PK11B-T78). The messages of a
    /// subscription ended before are dropped.
    fn xfrm(&mut self, generation: u64, x: crate::netlink::xfrm::Xfrm) {
        use crate::netlink::xfrm::Xfrm;
        let rt = &mut self.offload;
        if rt.xfrm_task.as_ref().is_none_or(|t| t.generation != generation) {
            return;
        }
        let ready = x != Xfrm::Lost;
        if rt.xfrm_ready != ready {
            rt.xfrm_ready = ready;
            self.dirty = true;
        }
        if x == Xfrm::Unavailable {
            rt.xfrm_unavailable = true;
            self.offload_ipsec_unfollowed();
        }
        if x == Xfrm::Changed {
            debug!("an IPsec policy or association changed: offload retires");
            self.offload_event(Cause::Ipsec);
        }
    }

    /// A reading of the traffic-control subscription: the findings of the
    /// devices still watched; one that covers every watched device lets
    /// offload install its objects. Readings of a subscription ended
    /// before are dropped.
    fn tc_reading(&mut self, generation: u64, reading: crate::netlink::tc::Reading) {
        let rt = &mut self.offload;
        if rt.tc_task.as_ref().is_none_or(|t| t.generation != generation) {
            return;
        }
        if rt.tc_watched.iter().all(|i| reading.contains_key(i)) && !rt.tc_synced {
            rt.tc_synced = true;
            self.dirty = true;
        }
        for (index, r) in reading {
            if !rt.tc_watched.contains(&index) {
                continue;
            }
            match r {
                Ok(c) => {
                    rt.tc_read.insert(index, c);
                    rt.tc_failed.remove(&index);
                }
                Err(e) => {
                    rt.tc_failed.insert(index, e);
                }
            }
        }
        let watched = rt.tc_watched.clone();
        rt.tc_read.retain(|i, _| watched.contains(i));
        rt.tc_failed.retain(|i, _| watched.contains(i));
        let mut found = Vec::new();
        for index in &watched {
            let name = self
                .system
                .links
                .get(index)
                .map_or_else(|| format!("#{index}"), |l| l.name.clone());
            let rt = &self.offload;
            found.extend(tc_found(&name, rt.tc_read.get(index), rt.tc_failed.get(index)));
        }
        self.record_tc(found);
    }

    /// The traffic-control findings and offload reasons.
    fn record_tc(&mut self, found: Vec<crate::offload::scan::Found>) {
        use crate::offload::state::Reason;
        let since = events::now_rfc3339();
        let findings = checks::offload_tc(&found, self.cfg.routing.flow_offload).status_findings(&since);
        self.status_dirty |= replace_findings(&mut self.nft_findings.tc, findings);
        let rt = &mut self.offload;
        let reasons: BTreeSet<Reason> = found
            .iter()
            .map(|f| Reason {
                code: f.code,
                interface: f.interface.clone(),
            })
            .collect();
        let held: Vec<Reason> = rt
            .state
            .reasons()
            .keys()
            .filter(|r| tc_reason(r) && !reasons.contains(r))
            .cloned()
            .collect();
        let mut changed = false;
        for r in held {
            changed |= rt.state.set(r, false, &since);
        }
        for r in reasons {
            changed |= rt.state.set(r, true, &since);
        }
        self.dirty |= changed;
    }

    /// Lost notifications (FR-OFL-9, FR-OFL-5): offload is suspended until
    /// the resynchronisation completes, and retired.
    fn offload_overrun(&mut self) {
        self.offload_reason(Code::OffloadResync, true);
        self.offload_event(Cause::Resync);
    }

    /// `offload_resync` ends once nothing lost remains to be read again:
    /// the routing resynchronisation's uninterrupted dump, and the
    /// replacement owed after an nftables overrun (FR-OFL-9).
    fn offload_resync_check(&mut self) {
        let managed = self.cfg.firewall.mode == FirewallMode::Managed;
        if !self.routing_resync_owed && !(self.overrun_due && managed) && !self.neigh_resync {
            self.offload_reason(Code::OffloadResync, false);
        }
    }

    /// Re-reads main in both families, whose kept routes follow the uplinks'
    /// indexes (design note 9 D2).
    fn reread_main(&mut self) {
        for f in Family::ALL {
            self.reread.insert((f, crate::netlink::msg::TABLE_MAIN));
        }
    }

    /// Router Advertisements arrived on an interface (the listener of
    /// `ra.rs`, which sees every one; `RTM_NEWPREFIX` would cover only those
    /// with prefix information). FR-DISC-5: they may have refreshed or shortened
    /// the lifetime of the default routes it installed on the interface
    /// without a route notification; their creation and their deletion by a
    /// zero lifetime are notified. A route of the kernel's Router
    /// Advertisement protocol counts even without a known expiry: a read
    /// within a clock tick of the expiry shows none. A report's entries
    /// make one pass, and each interface's tables are looked up once
    /// (19h C1).
    fn router_advertisements(&mut self, report: Vec<crate::ra::Advertisement>) {
        let mut interfaces = BTreeSet::new();
        for a in report {
            if self.router_advertisement(a) {
                interfaces.insert(a.ifindex);
            }
        }
        // The kernel refreshes an advertised route's lifetime in place,
        // without a notification: the defaults and, with the kill switch,
        // the local networks' on-link prefixes are re-read (PK9-F44).
        let tables: BTreeSet<(Family, u32)> = self
            .expiring()
            .filter(|r| discover::advertised(r) && r.nexthops.iter().any(|h| interfaces.contains(&h.ifindex)))
            .map(|r| (r.family, r.table))
            .collect();
        if !tables.is_empty() {
            debug!(
                ?interfaces,
                ?tables,
                "router advertisements: re-reading the tables of their routes"
            );
            self.reread.extend(tables);
            self.dirty = true;
        }
    }

    /// One entry of a report: the gateways and holds it concerns; whether
    /// it arrived on an uplink.
    fn router_advertisement(&mut self, a: crate::ra::Advertisement) -> bool {
        let i = a.ifindex;
        let Some(uplink) = self.uplink_on(i) else {
            return false;
        };
        // FR-DISC-3: the validity of a last gateway learnt from this
        // router's advertisements, refreshed, shortened or ended: the
        // memory of that uplink's IPv6 path only.
        let key = PathKey {
            uplink,
            family: Family::V6,
        };
        let mut changed = false;
        if let Some(g) = self.gateways.get_mut(&key) {
            changed = if a.overflow {
                g.overflow(i, a.received_ms)
            } else {
                g.advertisement(i, a.router, a.lifetime_s, a.received_ms, a.revoked)
            };
            if changed {
                debug!(ifindex = i, router = %a.router, lifetime = a.lifetime_s, revoked = a.revoked, retained = g.is_retained(), "router advertisement for a last gateway");
                self.dirty = true;
            }
        }
        // A zero lifetime from the gateway of a path in its roaming hold
        // ends the hold, whatever the kernel does with the route (PK12-D6);
        // a retained gateway's ended validity is the continuity check's.
        if let Some(p) = self.paths.get_mut(&key)
            && let Some(h) = &p.hold
            && (a.overflow || a.revoked || a.lifetime_s == 0)
            && h.path().ifindex == i
            && (a.overflow || h.path().gateway == Some(std::net::IpAddr::V6(a.router)))
        {
            info!(
                uplink = uplink.get(),
                "roaming hold ended: the gateway's router revoked it"
            );
            p.hold = None;
        }
        if changed {
            self.check_holds(false);
        }
        true
    }

    /// A nexthop object notification. Only the routes that use the object,
    /// directly or through a group, depend on it: an object that no route
    /// of the view uses cannot change discovery (a route that comes to use
    /// it arrives as its own notification), and replacing the gateway of
    /// one that routes use notifies them (FR-DISC-3).
    fn nexthop_notification(&mut self, m: &Message) {
        let (id, deleted) = match m {
            Message::NewNexthop(n) => (n.id, false),
            Message::DelNexthop(n) => (n.id, true),
            Message::Route(_) | Message::GetNexthops | Message::Tc(_) | Message::BridgeVlan(_) => return,
        };
        // Before applying: a deletion drops the object, and with it the
        // group membership by which its users are found.
        let users = self.system.nexthop_users(id);
        self.system.apply_message(&self.scope, m);
        if users.is_empty() {
            return;
        }
        if deleted {
            // Deleting an object deletes the IPv4 routes that use it
            // without a notification, and with nexthop_compat_mode = 0
            // possibly the IPv6 ones too (FR-COEX-3): their tables are
            // re-read.
            self.reread.extend(users);
        }
        self.dirty = true;
    }

    /// The default routes of the discovery tables, which make paths ready:
    /// the first routes of each table's range in the view, so that the
    /// other tables' routes cost nothing (design note 9 D2).
    fn discovery_defaults(&self) -> impl Iterator<Item = &crate::netlink::msg::ObservedRoute> {
        self.cfg
            .routing
            .discovery_tables
            .iter()
            .flat_map(|t| Family::ALL.into_iter().map(move |f| (f, *t)))
            .flat_map(|(f, t)| self.system.routes_in(f, t).take_while(|r| r.is_default()))
            .filter(|r| r.protocol != self.protocol)
    }

    /// The routes whose expiry the State tracks (FR-DISC-5): the discovery
    /// tables' defaults and, while the kill switch is on, the main table's
    /// routes through uplinks without a gateway, the local networks'
    /// candidates (FR-KS-12).
    fn expiring(&self) -> impl Iterator<Item = &crate::netlink::msg::ObservedRoute> {
        let local = self.cfg.routing.overlay_kill_switch;
        let uplinks = &self.scope.uplink_indexes;
        self.discovery_defaults().chain(
            Family::ALL
                .into_iter()
                .filter(move |_| local)
                .flat_map(|f| self.system.routes_in(f, crate::netlink::msg::TABLE_MAIN))
                .filter(|r| r.expires_at.is_some())
                .filter(move |r| crate::localnet::onlink_hop(r).is_some_and(|i| uplinks.contains(&i))),
        )
    }

    /// The next expiry of a tracked route (Router Advertisements) not
    /// handled yet, possibly already past: the kernel collects an expired
    /// route without a notification.
    fn next_expiry(&self) -> Option<Instant> {
        // Just after the expiry: the re-read then shows it past.
        self.expiring()
            .filter_map(|r| r.expires_at)
            .filter(|t| *t > self.expiry_checked)
            .min()
            .map(|t| Instant::from_std(t) + Duration::from_millis(50))
    }

    /// Re-reads the tables of routes whose known expiry has passed since
    /// the last check, before the next evaluation, which would otherwise
    /// count them as gone: an advertisement may have refreshed them without
    /// a notification (FR-DISC-5). Every pass does it, not only the
    /// expiry's own wake-up 50 ms later, since another event can come
    /// first. The re-read lists a route that has expired but is not
    /// collected yet with an expiry in the past, which counts as handled.
    fn reread_expired(&mut self) {
        let now = std::time::Instant::now();
        let tables: BTreeSet<(Family, u32)> = self
            .expiring()
            .filter(|r| r.expires_at.is_some_and(|t| t > self.expiry_checked) && r.expired(now))
            .map(|r| (r.family, r.table))
            .collect();
        if !tables.is_empty() {
            debug!(?tables, "re-reading the tables of expired routes");
            self.reread.extend(tables);
        }
        self.expiry_checked = now;
    }

    /// Whether `block`'s current identity has matched a device since the
    /// configuration was applied.
    fn identity_was_seen(&self, block: crate::identify::Block) -> bool {
        self.identification
            .entries
            .get(&block)
            .is_some_and(|e| self.identity_seen.contains(&(block, e.identity.clone())))
    }

    /// The uplink of device `ifindex`: the one that matches it, or the one
    /// whose paths last discovered it (a device just deleted).
    fn uplink_on(&self, ifindex: u32) -> Option<UplinkId> {
        self.identification.uplink_on(ifindex).or_else(|| {
            self.paths
                .iter()
                .find(|(_, p)| p.discovered.as_ref().and_then(|d| d.ifindex) == Some(ifindex))
                .map(|(k, _)| k.uplink)
        })
    }

    fn probe_report(&mut self, r: probe::Report) {
        match r {
            probe::Report::Failed(e) => {
                warn!(uplink = e.path.uplink.get(), family = %e.path.family, "prober failed: {}", e.error);
                if let Some(p) = self.paths.get_mut(&e.path)
                    && p.generation == e.generation
                {
                    p.prober = None;
                    self.dirty = true;
                }
            }
            probe::Report::Ended(path, generation) => {
                if self.paths.get(&path).is_some_and(|p| p.generation == generation) {
                    error!(uplink = path.uplink.get(), family = %path.family, "a prober ended unexpectedly");
                    self.fatal = Some(format!(
                        "the prober of uplink {} ({}) ended unexpectedly",
                        path.uplink.get(),
                        path.family
                    ));
                }
            }
            probe::Report::Batch(b) => {
                // Batch numbers are the daemon's: an older episode's or
                // generation's is not the one running.
                if self
                    .paths
                    .get_mut(&b.path)
                    .is_some_and(|p| p.batch.finished(b.batch, b.succeeded))
                {
                    info!(uplink = b.path.uplink.get(), family = %b.path.family, reached = b.reached, succeeded = b.succeeded, "diagnostic batch");
                    self.observe_detections();
                    self.status_dirty = true;
                }
            }
            probe::Report::Round(r) => {
                // Rounds already queued when their prober was replaced, or
                // when a reload removed the uplink and its paths.
                let current = self.paths.get_mut(&r.path).filter(|p| p.generation == r.generation);
                let Some((_, schedule)) = current.and_then(|p| p.prober.as_mut()) else {
                    debug!("discarding a round of an older generation (FR-PROBE-3)");
                    return;
                };
                if !schedule.ended(r.round, r.started) {
                    debug!(round = r.round, "discarding a round that is not the one in flight");
                    return;
                }
                self.status_dirty = true;
                // A round across a suspend is cancelled, and a resume the
                // State has not seen yet starts now (PK12-D16).
                let across = crate::clock::resumed(r.offsets.0, r.offsets.1);
                if across {
                    self.check_suspend();
                }
                // FR-PROBE-3: a cancelled round's attempts are all cancelled.
                let whole = r.cancelled || across;
                let cancelled = r.canceled + if whole { r.samples.len() } else { 0 };
                if cancelled > 0 {
                    let mut totals = self.totals();
                    *totals.cancelled.entry((r.path.uplink, r.path.family)).or_default() += cancelled as u64;
                }
                if whole {
                    info!(uplink = r.path.uplink.get(), family = %r.path.family, canceled = cancelled, "probe round cancelled");
                    self.reschedule();
                    return;
                }
                let h = self.hysteresis(r.path.uplink);
                let Some(health) = self.cfg.uplink(r.path.uplink).map(|u| &u.health) else {
                    return;
                };
                {
                    let mut totals = self.totals();
                    for sample in &r.samples {
                        let [ok, lost] = crate::metrics::PROBE_RESULTS;
                        let result = if sample.rtt.is_some() { ok } else { lost };
                        let key = (r.path.uplink, r.path.family, health.spelling(&sample.target), result);
                        crate::metrics::Totals::count(&mut totals.probe_samples, key);
                    }
                }
                // FR-PROBE-6: whether every `icmp` attempt of the round was
                // lost (`None` without one).
                let icmp_lost = r
                    .samples
                    .iter()
                    .filter(|s| s.target.icmp().is_some())
                    .map(|s| s.rtt.is_none())
                    .reduce(|a, b| a && b);
                let p = self.paths.get_mut(&r.path).expect("checked above");
                p.window.push(r.samples, usize::from(health.quality_window));
                p.stats = p.window.stats();
                let violations = quality::violations(&p.stats, &health.quality, health.quality_min_samples);
                if violations.is_empty() == p.violating {
                    p.violating = !violations.is_empty();
                    let list: Vec<String> = violations.iter().map(ToString::to_string).collect();
                    if p.violating {
                        info!(uplink = r.path.uplink.get(), family = %r.path.family, violations = %list.join(", "), "quality gate violated");
                    } else {
                        info!(uplink = r.path.uplink.get(), family = %r.path.family, "quality gates met");
                    }
                }
                let round = match (r.passed, violations.is_empty()) {
                    (false, _) => Round::Failed,
                    (true, true) => Round::Passed,
                    (true, false) => Round::Degraded,
                };
                debug!(uplink = r.path.uplink.get(), family = %r.path.family, passed = r.passed, reachable = r.reachable, loss = ?p.stats.loss, rtt = ?p.stats.rtt, jitter = ?p.stats.jitter, "probe round");
                p.last_round = Some(r.ended);
                p.last_passed = Some(round == Round::Passed);
                p.violated = if round == Round::Degraded {
                    violations.iter().map(status::QualityGate::from).collect()
                } else {
                    Vec::new()
                };
                if round == Round::Passed {
                    // FR-MAIL-3, FR-MAIL-5: the first passed round of the
                    // run; an outage's end.
                    self.outages.round_passed(&r.path);
                }
                let p = self.paths.get_mut(&r.path).expect("checked above");
                let was_suspected = suspected(&p.machine);
                let t = p.machine.round(round, h);
                // FR-PROBE-4: after a failed round of a path that stays
                // `up`, the fast cadence; a pass or `down` ends it.
                p.fast = round != Round::Passed && p.machine.is_up();
                // A path in use becoming suspected: one round for every
                // standby path of its family.
                if !was_suspected && suspected(&p.machine) && p.role == Some(Role::InUse) {
                    self.probe_standby(r.path.family);
                }
                let p = self.paths.get_mut(&r.path).expect("checked above");
                // A cause without a transition (a line down for quality
                // that stops answering, O1): the pass that plans its
                // target generation.
                self.dirty |= p.note_cause();
                if let Some(t) = t {
                    self.transitioned(r.path, t, None);
                    self.dirty = true;
                    self.write_checkpoint();
                }
                // FR-PROBE-6: the `icmp` attempts of a `down` path's rounds,
                // the one that took it `down` included (what an `up` path's
                // gather, the next `down` transition starts again).
                self.paths
                    .get_mut(&r.path)
                    .expect("checked above")
                    .batch
                    .round(icmp_lost);
                // The first failed round changes the schedule even without
                // a transition (PK12-D7).
                self.reschedule();
            }
        }
    }

    fn write_checkpoint(&mut self) {
        let c = self.checkpoint();
        // Best effort: a full queue drops it, the next one supersedes it.
        if self.lanes.persist(PersistJob::Checkpoint(Box::new(c))) == Err(Lost::Closed) {
            self.lost();
        }
        self.last_checkpoint = Instant::now();
    }

    /// At shutdown, once the lanes have stopped.
    fn write_checkpoint_now(&mut self) {
        if let Err(e) = self.state_dir.write_checkpoint(&self.checkpoint()) {
            warn!("health checkpoint: {e}");
        }
    }

    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            boot_id: self.boot_id.clone(),
            boottime_ms: now_ms(),
            config_digest: self.cfg.digest.clone(),
            structure: self.cfg.structural().into(),
            paths: self
                .paths
                .iter()
                .map(|(k, p)| {
                    let ready = p.discovered.as_ref().and_then(|d| d.ready.as_ref().ok());
                    let snap = p.machine.snapshot();
                    PathCheckpoint {
                        uplink: k.uplink.get(),
                        family: k.family.key().into(),
                        ifindex: p.discovered.as_ref().and_then(|d| d.ifindex),
                        source: ready.map(|r| r.source),
                        gateway: ready.and_then(|r| r.gateway),
                        up: p.machine.is_up(),
                        since_ms: p.since_ms,
                        passes: snap.passes,
                        failures: snap.failures,
                        // FR-DISC-3: the last gateway on the device the
                        // checkpoint names.
                        last_gateway: self
                            .gateways
                            .get(k)
                            .and_then(|g| g.last.as_ref())
                            .filter(|l| p.discovered.as_ref().and_then(|d| d.ifindex) == Some(l.ifindex))
                            .map(discover::retain::Learnt::record),
                    }
                })
                .collect(),
            active_v4: self
                .active
                .get(&Family::V4)
                .map(|s| s.iter().map(|i| i.get()).collect())
                .unwrap_or_default(),
            active_v6: self
                .active
                .get(&Family::V6)
                .map(|s| s.iter().map(|i| i.get()).collect())
                .unwrap_or_default(),
        }
    }

    /// Starts the next command if none is in progress.
    /// A command of the control socket. The event loop takes one only
    /// while no other command and no reload is in progress: the API's
    /// bounded queue is the only one (FR-API-4).
    fn start_order(
        &mut self,
        Order {
            action,
            reply,
            received,
        }: Order,
    ) {
        // Its client gave up waiting (it was told the command may still
        // complete): a stale change is not applied.
        if reply.is_closed() {
            info!(?action, "a command whose client stopped waiting is dropped");
            return;
        }
        // Each command's wait for its application counts from `received`
        // ([`Order::received`]), as the API's does.
        match action {
            Action::Drain { uplink, force } => self.start_drain(&uplink, true, force, reply, received),
            Action::Undrain { uplink } => self.start_drain(&uplink, false, false, reply, received),
            Action::PortalLogin { uplink, length, at_ms } => self.start_portal(&uplink, length, at_ms, reply, received),
            Action::PortalLoginEnd { uplink } => self.end_portal(&uplink, reply, received),
            Action::Reload { if_digest } => {
                self.command = Some(Active::Reloading {
                    reply,
                    if_digest,
                    received,
                });
                self.start_reload();
            }
            Action::Forget { kind, name } => self.start_forget(kind, name, reply, received),
            Action::ResetUdpFlows { uplink, dry_run } => self.start_reset(uplink, dry_run, reply, received),
        }
    }

    /// A command wrote its intent or ended: a SIGHUP reload deferred
    /// meanwhile starts.
    fn intent_written(&mut self) {
        if self.reload.is_none() && std::mem::take(&mut self.reload_deferred) {
            self.start_reload();
        }
    }

    /// Whether `uplink`'s path in `family` is ready.
    fn is_ready(&self, uplink: UplinkId, family: Family) -> bool {
        self.paths
            .get(&PathKey { uplink, family })
            .is_some_and(|p| p.machine.is_ready())
    }

    /// The candidates of a family (§2): eligible (a priority, not drained)
    /// and ready.
    fn candidates(&self, family: Family) -> Vec<UplinkId> {
        self.cfg
            .uplinks
            .iter()
            .filter(|u| u.priority.is_some() && !self.drained.contains(&u.id) && self.is_ready(u.id, family))
            .map(|u| u.id)
            .collect()
    }

    /// FR-SEL-4: the strategies that `uplink`'s drain leaves without
    /// candidates, per managed family: no member that enables the family is
    /// ready and undrained, `drained` including `uplink`.
    fn strategies_without_candidates(
        &self,
        uplink: UplinkId,
        drained: &BTreeSet<UplinkId>,
    ) -> Vec<StrategyWithoutCandidates> {
        let mut v = Vec::new();
        for family in Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)) {
            for s in &self.cfg.selections {
                let (SelectionKey::Strategy(name), Some(last_resort)) = (&s.key, s.last_resort) else {
                    continue;
                };
                let mut members = s.tiers.iter().flatten();
                if members.clone().any(|m| *m == uplink)
                    && !members.any(|m| !drained.contains(m) && self.is_ready(*m, family))
                {
                    v.push(StrategyWithoutCandidates {
                        family,
                        strategy: name.clone(),
                        last_resort,
                    });
                }
            }
        }
        v
    }

    /// FR-SEL-3, FR-SEL-4: drain or undrain, persisted before it applies.
    fn start_drain(&mut self, name: &str, drain: bool, force: bool, reply: oneshot::Sender<Answer>, received: Instant) {
        let Some(u) = self.cfg.uplinks.iter().find(|u| u.name == name) else {
            let _ = reply.send(Answer::error(
                ErrorCode::NotFound,
                format!("no uplink is named {name:?}"),
            ));
            return;
        };
        let id = u.id;
        if drain && !force {
            let last: Vec<String> = Family::ALL
                .into_iter()
                .filter(|f| self.candidates(*f) == [id])
                .map(|f| f.to_string())
                .collect();
            if !last.is_empty() {
                let _ = reply.send(Answer::error(
                    ErrorCode::LastCandidate,
                    format!(
                        "{name} is the last {} candidate of the lines with a priority; draining it needs force",
                        last.join(" and ")
                    ),
                ));
                return;
            }
        }
        let mut drained = self.drained.clone();
        if drain {
            drained.insert(id);
        } else {
            drained.remove(&id);
        }
        let left = if drain {
            self.strategies_without_candidates(id, &drained)
        } else {
            Vec::new()
        };
        let names = drained
            .iter()
            .filter_map(|i| self.cfg.uplink(*i))
            .map(|u| u.name.clone());
        let state = state::DrainState::of(names);
        let seq = self.next_seq();
        match self.lanes.persist(PersistJob::Drain { seq, state }) {
            Ok(()) => {
                self.command = Some(Active::Persisting {
                    seq,
                    uplink: id,
                    drain,
                    force,
                    left,
                    reply,
                    received,
                })
            }
            Err(Lost::Full) => {
                let _ = reply.send(Answer::error(ErrorCode::Busy, "the state directory is busy; not taken"));
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    /// FR-MARK-4: `forget KIND NAME`, decided against the running
    /// configuration in the persistence lane, which owns the manifest.
    fn start_forget(
        &mut self,
        kind: config::BindingKind,
        name: String,
        reply: oneshot::Sender<Answer>,
        received: Instant,
    ) {
        // A clear that completed after the first request's answer.
        if kind == config::BindingKind::Uplink
            && self.manifest.number(kind, &name).is_none()
            && let Some(r) = self.receipts.iter().find(|r| r.key == name)
        {
            let _ = reply.send(Answer::json(
                StatusCode::OK,
                &uplink_forget(&r.key, r.number, None, Some(r.cleared)),
            ));
            return;
        }
        if kind == config::BindingKind::Uplink {
            // Asked again: a failed clear is retried now.
            self.clear_failed.remove(&name);
        }
        let seq = self.next_seq();
        match self.lanes.persist(PersistJob::Forget {
            seq,
            kind,
            name,
            config: Arc::clone(&self.cfg.config),
        }) {
            Ok(()) => self.command = Some(Active::Forgetting { seq, reply, received }),
            Err(Lost::Full) => {
                let _ = reply.send(Answer::error(ErrorCode::Busy, "the state directory is busy; not taken"));
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn forgotten(&mut self, seq: u64, result: std::result::Result<ForgetAnswer, (ErrorCode, String)>) {
        let Some(Active::Forgetting { reply, received, .. }) = self
            .command
            .take_if(|c| matches!(c, Active::Forgetting { seq: s, .. } if *s == seq))
        else {
            return;
        };
        let answer = match result {
            // An uplink's pending clear: the answer waits for the clear and
            // the release (design note 10 D6).
            Ok(a)
                if a.kind == config::BindingKind::Uplink
                    && a.result == ForgetResult::Incomplete
                    && a.reason.is_none() =>
            {
                self.command = Some(Active::Clearing {
                    key: a.name,
                    number: u8::try_from(a.number).unwrap_or_default(),
                    since: received,
                    reply,
                });
                self.status_dirty = true;
                self.dirty = true;
                return;
            }
            Ok(mut a) => {
                info!(kind = a.kind.word(), name = %a.name, number = a.number, result = a.result.as_str(), reason = a.reason.as_deref().unwrap_or(""), "forget");
                // FR-MARK-4: a released group's sockets, read outside the
                // State (INV-8) before the answer.
                if let Some(n) = a.released_group() {
                    let mask = self.cfg.routing.fwmark_mask;
                    self.lanes.spawn(async move {
                        a.sockets_left = crate::sockets::carrying(mask, crate::model::FieldValue::group(n)).await;
                        let _ = reply.send(Answer::json(StatusCode::OK, &a));
                    });
                    self.status_dirty = true;
                    self.intent_written();
                    return;
                }
                Answer::json(StatusCode::OK, &a)
            }
            Err((code, e)) => Answer::error(code, e),
        };
        let _ = reply.send(answer);
        // A pending clear is a finding of the status (FR-MARK-4).
        self.status_dirty = true;
        self.intent_written();
    }

    /// Starts the next pending label clear (FR-MARK-4, design note 10 D6):
    /// one at a time, never during a reload, once the table applied is
    /// known and the running configuration's (no rule of PolyWAN's then
    /// writes a forgotten uplink's bit; the job checks the whole ruleset).
    fn dispatch_clear(&mut self) {
        // Never behind a reset in the lane: a reload would wait for both
        // (PK10-R2).
        if self.manifest.pending_clears.is_empty()
            || self.clearing.is_some()
            || self.sweeping.is_some()
            || self.resetting.is_some()
            || self.recovering.is_some()
            || self.reload.is_some()
            || self.applied_generation != self.desired_generation
        {
            return;
        }
        let Some(p) = self
            .manifest
            .pending_clears
            .iter()
            .find(|p| !self.clear_failed.contains(&p.key) && !self.cfg.config.uses(config::BindingKind::Uplink, &p.key))
            .cloned()
        else {
            return;
        };
        if !self.table_known(&self.applied_routing()) {
            return;
        }
        // A transport lookup ahead in the lane yields (PK10-R25).
        self.cancel_transport();
        let seq = self.next_seq();
        let cancel = crate::flows::Cancel::default();
        let job = worker::CtJob::Clear {
            seq,
            bit: 64 + p.number,
            nft: self.cfg.firewall.nft_path.clone(),
            cancel: cancel.clone(),
        };
        match self.lanes.conntrack(job) {
            Ok(()) => {
                info!(uplink = %p.key, number = p.number, "clearing the forgotten uplink's conntrack label bit");
                self.clearing = Some(Clearing {
                    seq,
                    key: p.key,
                    number: p.number,
                    since: p.since,
                    cancel,
                    cleared: None,
                });
            }
            Err(Lost::Full) => {}
            Err(Lost::Closed) => self.lost(),
        }
    }

    /// Starts the next portal-login sweep (FR-KS-4): one job at a time in
    /// the lane, never during a reload, for a line without an open window
    /// once the applied table is the desired one and the kernel's readback
    /// shows the line's gate absent (removed by the window's end, or
    /// expired), so that no new connection gets the window's W meanwhile.
    fn dispatch_sweep(&mut self) {
        if self.sweeping.is_some()
            || self.clearing.is_some()
            || self.resetting.is_some()
            || self.recovering.is_some()
            || self.reload.is_some()
            || self.applied_generation != self.desired_generation
        {
            return;
        }
        let Some(id) = self.sweeps.next(self.portal.uplink()) else {
            return;
        };
        // The table applied, as acknowledged, holds no element for the
        // line, whatever its deadline: after a suspend the deadline on
        // CLOCK_BOOTTIME can pass while the kernel's element lives on, until
        // the end's transaction removes it (Codex).
        let routing = self.applied_routing();
        let gate_absent = self
            .nft_applied
            .as_ref()
            .is_some_and(|(t, _)| t.set(&nft::portal_set(id)).is_none_or(|s| s.elements.is_empty()));
        if !gate_absent || !self.table_known(&routing) {
            return;
        }
        self.cancel_transport();
        let seq = self.next_seq();
        let cancel = crate::flows::Cancel::default();
        let mask = self.cfg.routing.fwmark_mask;
        let job = worker::CtJob::Sweep {
            seq,
            value: mask.encode(FieldValue::path(id)),
            mask: mask.mask(),
            cancel: cancel.clone(),
        };
        match self.lanes.conntrack(job) {
            Ok(()) => {
                debug!(id = %id, "sweeping the ended portal-login window's connections");
                let epoch = self.sweeps.epoch(id);
                self.sweeping = Some(Sweeping { seq, id, epoch, cancel });
            }
            Err(Lost::Full) => {}
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn swept(&mut self, seq: u64, result: crate::flows::Swept) {
        let Some(s) = self.sweeping.take_if(|s| s.seq == seq) else {
            return;
        };
        match result.incomplete {
            None => {
                info!(
                    id = %s.id,
                    deleted = result.deleted,
                    "portal-login window ended: its connections other than TCP deleted"
                );
                self.sweeps.done(s.id, s.epoch);
            }
            // A window opened on the line meanwhile: swept after it.
            Some(_) if self.portal.uplink() == Some(s.id) => {}
            Some(why) => {
                warn!(
                    id = %s.id,
                    deleted = result.deleted,
                    "the sweep of the ended portal-login window's connections did not complete, retried at the next full reconciliation: {why}"
                );
                self.sweeps.fail(s.id);
            }
        }
    }

    fn cleared(&mut self, seq: u64, result: crate::flows::Cleared) {
        if !self
            .clearing
            .as_ref()
            .is_some_and(|c| c.seq == seq && c.cleared.is_none())
        {
            return;
        }
        if let Some(why) = result.incomplete {
            let c = self.clearing.take().expect("checked");
            warn!(uplink = %c.key, cleared = result.cleared, "forget_incomplete: the label clear did not complete: {why}");
            self.clear_failed.insert(c.key.clone());
            self.answer_clear(&c.key, forget_incomplete(&c.key, c.number, why, Some(result.cleared)));
            self.intent_written();
            return;
        }
        let seq = self.next_seq();
        let c = self.clearing.as_mut().expect("checked");
        c.cleared = Some(result.cleared);
        c.seq = seq;
        let job = PersistJob::Release {
            seq,
            key: c.key.clone(),
            number: c.number,
            since: c.since.clone(),
        };
        match self.lanes.persist(job) {
            Ok(()) => {}
            Err(Lost::Full) => {
                // Retried with a new clear at the next full reconciliation.
                let c = self.clearing.take().expect("checked");
                self.clear_failed.insert(c.key);
                self.intent_written();
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn released(&mut self, seq: u64, result: std::result::Result<(), String>) {
        let Some(c) = self.clearing.take_if(|c| c.seq == seq && c.cleared.is_some()) else {
            return;
        };
        let cleared = c.cleared.unwrap_or_default();
        let answer = match result {
            Ok(()) => {
                info!(uplink = %c.key, number = c.number, cleared, "forget: label bit cleared, id released");
                // FR-UDP-1: a removed path stays failed until forgotten;
                // its findings go with it (PK10-R26).
                self.recovery
                    .failed
                    .retain(|_, f| f.removed.as_ref().is_none_or(|r| r.uplink != c.key));
                self.set_unlabelled();
                if self.receipts.len() == RECEIPTS {
                    self.receipts.pop_front();
                }
                self.receipts.retain(|r| r.key != c.key);
                self.receipts.push_back(Receipt {
                    key: c.key.clone(),
                    number: c.number,
                    cleared,
                });
                Answer::json(StatusCode::OK, &uplink_forget(&c.key, c.number, None, Some(cleared)))
            }
            Err(e) => {
                warn!(uplink = %c.key, "forget_incomplete: the id was not released: {e}");
                self.clear_failed.insert(c.key.clone());
                forget_incomplete(&c.key, c.number, e, Some(cleared))
            }
        };
        self.answer_clear(&c.key, answer);
        self.status_dirty = true;
        self.intent_written();
    }

    /// Answers the `forget` waiting for `key`'s clear, if any.
    fn answer_clear(&mut self, key: &str, answer: Answer) {
        if let Some(Active::Clearing { reply, .. }) = self
            .command
            .take_if(|c| matches!(c, Active::Clearing { key: k, .. } if k == key))
        {
            let _ = reply.send(answer);
        }
    }

    /// Whether PolyWAN's installed table is known (PK10-D5, PK10-D6): in
    /// managed mode the table applied, while it is known to be the one
    /// installed (`routing`'s windows); in external mode the current
    /// derivation, once a comparison found the loaded table matching it
    /// (FR-FW-2, PK10-R13).
    fn table_known(&self, routing: &applied::Routing) -> bool {
        match self.cfg.firewall.mode {
            FirewallMode::Managed => routing.windows.is_some(),
            FirewallMode::External => self
                .external_matched
                .as_ref()
                .is_some_and(|(t, _)| t.same_structure(&self.nft_table)),
        }
    }

    /// Whether the installed table assigns path `k` (a removal's artifact,
    /// FR-UDP-1, PK10-D6): in external mode as the loaded table last
    /// listed does (PK10-R14).
    fn assigns(&self, k: &PathKey) -> bool {
        match self.cfg.firewall.mode {
            FirewallMode::Managed => self
                .nft_applied
                .as_ref()
                .is_some_and(|(_, a)| a.iter().any(|(x, _)| x == k)),
            FirewallMode::External => self.external_matched.as_ref().is_none_or(|(_, a)| {
                a.iter()
                    .any(|(id, f)| *id == k.uplink.get() && f.is_none_or(|f| f == k.family))
            }),
        }
    }

    /// Whether the installed table holds recovery's label rules, so that a
    /// reset entry is labelled at its next packet (FR-UDP-6's
    /// `labels_missing`).
    fn labels_installed(&self) -> bool {
        let sets_r = |t: &nft::Table| {
            t.rules()
                .any(|(_, r)| r.statements.contains(&nft::Statement::SetLabel(nft::Label::R)))
        };
        let installed = match self.cfg.firewall.mode {
            FirewallMode::Managed => self.nft_applied.as_ref().map(|(t, _)| &**t),
            FirewallMode::External => Some(&*self.nft_table),
        };
        self.table_known(&self.applied_routing()) && installed.is_some_and(sets_r)
    }

    /// FR-UDP-6: `reset-udp-flows`, judged in the conntrack lane on inputs
    /// frozen now (design note 10 D9): the path values of the uplink named,
    /// or of every configured uplink and every reserved id, each family's
    /// translation (a reserved id's, or a family no longer enabled, from the
    /// manifest's `nat` history), the router's addresses and the downlinks.
    fn start_reset(
        &mut self,
        uplink: Option<String>,
        dry_run: bool,
        reply: oneshot::Sender<Answer>,
        received: Instant,
    ) {
        let refusal = if !self.cfg.udp_recovery_on() {
            Some((
                ErrorCode::UdpRecoveryOff,
                if self.cfg.downlinks.is_empty() {
                    "A reset applies only to a router with downlinks, and this configuration has none."
                } else {
                    "Turn UDP recovery on (routing.udp_recovery = true) and reload before a reset. Why: a reset flow is pinned again at its next packet, and only recovery moves it off a failed line later."
                },
            ))
        } else if !self.labels_installed() {
            Some((
                ErrorCode::LabelsMissing,
                "Retry once PolyWAN's table is installed (polywan status shows no pending change and no nftables finding). Why: a reset flow gets its labels from that table's rules at its next packet; without them it would stay unjudged.",
            ))
        } else if self.resetting.is_some() {
            Some((ErrorCode::Busy, "a reset is already running; not taken"))
        } else {
            None
        };
        if let Some((code, message)) = refusal {
            let _ = reply.send(Answer::error(code, message));
            return;
        }
        if let Some(name) = &uplink
            && !self.cfg.uplinks.iter().any(|u| u.name == *name)
        {
            let _ = reply.send(Answer::error(
                ErrorCode::NotFound,
                format!("no uplink {name} is configured"),
            ));
            return;
        }
        let plan = self.reset_plan(uplink.as_deref(), dry_run);
        let inputs = (plan.paths.clone(), plan.direction.downlinks.clone());
        self.cancel_transport();
        let seq = self.next_seq();
        let cancel = crate::flows::Cancel::default();
        let job = worker::CtJob::Reset {
            seq,
            plan,
            cancel: cancel.clone(),
        };
        match self.lanes.conntrack(job) {
            Ok(()) => {
                // The command does not wait behind an evaluation, which
                // runs again after it (PK10-F5).
                self.cancel_recovery();
                info!(
                    uplink = uplink.as_deref().unwrap_or("every uplink"),
                    dry_run, "reset-udp-flows"
                );
                self.resetting = Some(Resetting {
                    seq,
                    since: received,
                    reply: Some(reply),
                    uplink,
                    dry_run,
                    cancel,
                    inputs,
                });
            }
            Err(Lost::Full) => {
                let _ = reply.send(Answer::error(
                    ErrorCode::Busy,
                    "conntrack work is queued; not taken, retry",
                ));
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn reset_plan(&self, uplink: Option<&str>, dry_run: bool) -> crate::flows::ResetPlan {
        let mut paths: Vec<_> = self
            .cfg
            .uplinks
            .iter()
            .filter(|u| uplink.is_none_or(|n| n == u.name))
            .map(|u| self.reset_path(&u.name, u.id))
            .collect();
        if uplink.is_none() {
            paths.extend(
                self.manifest
                    .bindings
                    .iter()
                    .filter(|b| {
                        b.kind == config::BindingKind::Uplink
                            && !self.cfg.config.uses(config::BindingKind::Uplink, &b.key)
                    })
                    .filter_map(|b| Some(self.reset_path(&b.key, UplinkId::new(b.number)?))),
            );
        }
        crate::flows::ResetPlan {
            paths,
            direction: self.direction(),
            dry_run,
        }
    }

    /// An uplink's path value and per-family translation, as a reset
    /// judges them: the running configuration's `nat`, or for a family it
    /// no longer enables (a reserved id's too) the manifest's history.
    fn reset_path(&self, key: &str, id: UplinkId) -> crate::flows::ResetPath {
        let mask = self.cfg.routing.fwmark_mask;
        let uplink = self.cfg.uplinks.iter().find(|u| u.name == key);
        let translates = Family::ALL.map(|f| match uplink.and_then(|u| u.path(f)) {
            Some(p) => Some(p.nat.is_some_and(|n| n != config::Nat::None)),
            None => {
                let h = self.manifest.nat.get(key)?;
                let nat = match f {
                    Family::V4 => h.ipv4,
                    Family::V6 => h.ipv6,
                }?;
                Some(nat != config::Nat::None)
            }
        });
        crate::flows::ResetPath {
            uplink: key.to_owned(),
            value: mask.encode(FieldValue::path(id)),
            mask: mask.mask(),
            translates,
        }
    }

    /// What FR-UDP-6's direction test reads from the view.
    fn direction(&self) -> crate::flows::Direction {
        crate::flows::Direction {
            router: self.system.addresses.values().map(|a| a.address).collect(),
            downlinks: (0..self.cfg.downlinks.len())
                .filter_map(|k| Some(self.identification.device(crate::identify::Block::Downlink(k))?.index))
                .collect(),
            configured: self
                .system
                .links
                .values()
                .filter(|l| {
                    self.identification.uplink_on(l.index).is_some()
                        || self.cfg.overlays.iter().any(|o| o.interface == l.name)
                })
                .map(|l| l.index)
                .collect(),
            nexthops: self
                .system
                .nexthops
                .iter()
                .map(|(id, n)| (*id, nexthop_interfaces(&self.system.nexthops, n)))
                .collect(),
        }
    }

    /// A reset ended: its event and metrics (not for a dry run), and its
    /// answer when the command still waits.
    fn reset_done(&mut self, seq: u64, result: crate::flows::Reset) {
        let Some(r) = self.resetting.take_if(|r| r.seq == seq) else {
            return;
        };
        let answer = reset_answer(r.dry_run, &result);
        // FR-UDP-4 as amended (FR-OFL-5): deleted entries may have left
        // evidence their tuples' next connections would inherit; one
        // coalesced retirement follows, whatever the reset's outcome.
        if !r.dry_run && answer.counts.deleted > 0 {
            self.offload_event(Cause::Routing);
        }
        if !r.dry_run {
            let c = &answer.counts;
            {
                let mut totals = self.totals();
                for (result, n) in [
                    ("deleted", c.deleted),
                    ("ended", c.ended),
                    ("refused", c.refused),
                    ("failed", c.failed),
                ] {
                    *totals.flows_reset.entry(result).or_default() += n;
                }
            }
            let message = format!("UDP flows reset: {c}");
            if let Some(e) = &result.error {
                warn!(
                    uplink = r.uplink.as_deref().unwrap_or("every uplink"),
                    "the UDP flow reset stopped: {e}"
                );
            }
            let event = NewEvent::new(
                EventBody::UdpFlowsReset {
                    counts: Some(c.clone()),
                },
                message,
            );
            self.pending_events.push(match &r.uplink {
                Some(u) => event.uplink(u),
                None => event,
            });
        }
        if let Some(reply) = r.reply {
            let _ = reply.send(Answer::json(StatusCode::OK, &answer));
        }
    }

    /// H of FR-UDP-3 in `family`: the uplinks enabling it whose path is up
    /// and ready, not drained.
    fn recovery_healthy(&self, family: Family) -> BTreeSet<UplinkId> {
        self.cfg
            .uplinks
            .iter()
            .filter(|u| u.path(family).is_some() && !self.drained.contains(&u.id))
            .filter(|u| {
                self.paths
                    .get(&PathKey { uplink: u.id, family })
                    .is_some_and(|p| p.machine.is_up() && p.machine.is_ready())
            })
            .map(|u| u.id)
            .collect()
    }

    /// The uplink of an installed next hop in `family`, by its ready
    /// path's interface and gateway, else by the interface of a path not
    /// ready while its route stays installed (PK10-F2, R16: its line is
    /// then known unhealthy, not unknown).
    fn uplink_of_hop(&self, family: Family, h: &plan::NextHop) -> Option<UplinkId> {
        let paths = || self.paths.iter().filter(|(k, _)| k.family == family);
        paths()
            .find(|(_, p)| {
                p.discovered
                    .as_ref()
                    .and_then(|d| d.ready.as_ref().ok())
                    .is_some_and(|r| r.ifindex == h.ifindex && (h.gateway.is_none() || r.gateway == h.gateway))
            })
            .or_else(|| {
                paths().find(|(_, p)| {
                    p.discovered
                        .as_ref()
                        .is_some_and(|d| d.ready.is_err() && d.ifindex == Some(h.ifindex))
                })
            })
            .map(|(k, _)| k.uplink)
    }

    /// H and D for a failed path from the applied snapshot (FR-UDP-3).
    fn recovery_judged(&self, key: PathKey, routing: &applied::Routing) -> crate::recovery::Judged {
        let f = key.family;
        let healthy = self.recovery_healthy(f);
        let stage = crate::recovery::stage(
            f,
            routing,
            |h| self.uplink_of_hop(f, h),
            |table| {
                self.overlays
                    .current
                    .iter()
                    .find(|o| o.outcome.derived().is_some_and(|d| d.table == table))?
                    .ifindex
            },
            |overlays| crate::overlay::union_coverage(&self.system, f, overlays),
        );
        crate::recovery::Judged {
            fallthrough: crate::recovery::decide(key.uplink, &stage, &healthy, self.cfg.routing.overlay_kill_switch),
            healthy,
            delete: self.paths.iter().any(|(p, r)| p.family == f && r.machine.is_up()),
        }
    }

    /// FR-UDP-1, after every pass and every evaluation's end: the failed
    /// paths (`planned`: the pass computed a desired generation, which the
    /// failures without one wait for), their H and D, the cancellation of
    /// an evaluation whose inputs changed, and the next evaluation.
    fn schedule_recovery(&mut self, planned: bool) {
        if !self.cfg.udp_recovery_on() {
            self.cancel_recovery();
            self.recovery.failed.clear();
            self.set_unlabelled();
            return;
        }
        let configured = |cfg: &Resolved, k: &PathKey| {
            cfg.manages(k.family) && cfg.uplink(k.uplink).is_some_and(|u| u.path(k.family).is_some())
        };
        let mut ended = false;
        for (k, p) in &self.paths {
            if configured(&self.cfg, k) {
                ended |= self.recovery.observe(*k, p.failing_since);
            }
        }
        let cfg = &self.cfg;
        self.recovery
            .failed
            .retain(|k, f| f.removed.is_some() || configured(cfg, k));
        if ended {
            self.set_unlabelled();
        }
        if planned {
            self.recovery.planned(self.desired_generation);
        }
        if self.recovery.failed.is_empty() {
            self.cancel_recovery();
            return;
        }
        let routing = self.applied_routing();
        // PK10-D6: never on a snapshot that may change at once or a table
        // not known to be installed; one conntrack job at a time.
        let quiet = !routing.settling && self.table_known(&routing);
        let held = !quiet || self.resetting.is_some() || self.clearing.is_some() || self.sweeping.is_some();
        if held && self.recovering.is_none() {
            return;
        }
        let judged: BTreeMap<PathKey, crate::recovery::Judged> = self
            .recovery
            .failed
            .keys()
            .map(|k| (*k, self.recovery_judged(*k, &routing)))
            .collect();
        // PK10-D7: inputs changed, the evaluation stops before its next
        // batch.
        if let Some(r) = &self.recovering
            && r.keys.iter().any(|(k, j)| judged.get(k) != Some(j))
        {
            r.cancel.cancel();
        }
        if held || self.recovering.is_some() {
            return;
        }
        // A removal's artifacts are gone (FR-UDP-1, PK10-D6): its
        // assignment, and its next hops unless a configured path shares
        // its interface.
        let gone = |k: &PathKey, r: &crate::recovery::Removed| {
            let shared = self
                .paths
                .values()
                .any(|p| p.discovered.as_ref().and_then(|d| d.ifindex) == r.ifindex);
            let routed = routing.families.get(&k.family).is_some_and(|f| {
                let mut hops = f
                    .balancing
                    .iter()
                    .chain(f.selections.values().flatten())
                    .chain(&f.portal);
                r.ifindex.is_some_and(|i| hops.any(|h| h.ifindex == i))
            });
            !self.assigns(k) && (shared || !routed)
        };
        let guarded = |f: Family| routing.families.get(&f).is_some_and(|r| r.transition_guard);
        let due: Vec<PathKey> = self
            .recovery
            .due(Instant::now(), self.applied_generation)
            .filter(|(k, f)| {
                f.judged.as_ref() != judged.get(k)
                    && !guarded(k.family)
                    && f.removed.as_ref().is_none_or(|r| gone(k, r))
            })
            .map(|(k, _)| *k)
            .collect();
        let Some(uplink) = due.first().map(|k| k.uplink) else {
            return;
        };
        let keys: Vec<(PathKey, crate::recovery::Judged)> = due
            .iter()
            .filter(|k| k.uplink == uplink)
            .map(|k| (*k, judged[k].clone()))
            .collect();
        self.dispatch_recovery(keys);
    }

    /// Stops the transport lookup in flight, for a clear or a reset behind
    /// it in the lane (PK10-R25).
    fn cancel_transport(&self) {
        if let Some((.., c)) = &self.transport_flight {
            c.cancel();
        }
    }

    /// Stops the evaluation in flight before its next batch (PK10-D7).
    fn cancel_recovery(&self) {
        if let Some(r) = &self.recovering {
            r.cancel.cancel();
        }
    }

    /// Queues the evaluation of one uplink's failed paths (FR-UDP-3, D8):
    /// families of one uplink share one dump (PK10-D7).
    fn dispatch_recovery(&mut self, keys: Vec<(PathKey, crate::recovery::Judged)>) {
        let id = keys[0].0.uplink;
        let Some(name) = self.failed_uplink(&keys[0].0) else {
            return;
        };
        let families = keys
            .iter()
            .map(|(k, j)| {
                let ifindex = match self.paths.get(k).and_then(|p| p.discovered.as_ref()) {
                    Some(d) => d.ifindex,
                    None => self.recovery.failed.get(k).and_then(|f| f.removed.as_ref()?.ifindex),
                };
                crate::flows::RecoveryFamily {
                    family: k.family,
                    healthy: j.healthy.clone(),
                    fallthrough: j.fallthrough,
                    delete: j.delete,
                    ifindex,
                }
            })
            .collect();
        let plan = crate::flows::RecoveryPlan {
            path: self.reset_path(&name, id),
            families,
            direction: self.direction(),
        };
        let seq = self.next_seq();
        let cancel = crate::flows::Cancel::default();
        let job = worker::CtJob::Recover {
            seq,
            plan: Box::new(plan),
            cancel: cancel.clone(),
        };
        match self.lanes.conntrack(job) {
            Ok(()) => {
                for (k, j) in &keys {
                    let failed_for = self.recovery.failed.get(k).map(|f| f.start.elapsed().as_secs());
                    info!(uplink = %name, family = %k.family, failed_for_s = ?failed_for, healthy = ?self.cfg.uplink_names(&j.healthy), fallthrough = ?j.fallthrough, "UDP recovery: evaluating the failed path");
                }
                self.recovering = Some(Recovering {
                    seq,
                    uplink: name,
                    keys,
                    cancel,
                });
            }
            Err(Lost::Full) => {}
            Err(Lost::Closed) => self.lost(),
        }
    }

    /// An evaluation ended (FR-UDP-4): its events, metrics and log lines,
    /// what it judged, the retry of a failed one, FR-UDP-5's findings.
    fn recovered(&mut self, seq: u64, result: crate::flows::Recovered) {
        let Some(r) = self.recovering.take_if(|r| r.seq == seq) else {
            return;
        };
        let cancelled = r.cancel.cancelled();
        let complete = result.error.is_none();
        let configured = self.cfg.uplinks.iter().any(|u| u.name == r.uplink);
        // FR-UDP-4 as amended (FR-OFL-5): an evaluation that deleted
        // entries, complete, failed or cancelled, retires once.
        if result.families.iter().any(|f| f.counts.deleted > 0) {
            self.offload_event(Cause::Routing);
        }
        let mut counted = Vec::new();
        for ((key, judged), done) in r.keys.iter().zip(&result.families) {
            let c = &done.counts;
            {
                let mut totals = self.totals();
                let t = totals.recovery.entry((r.uplink.clone(), key.family)).or_default();
                t.counts.add(c);
                t.reselected += done.reselected;
            }
            let mut message = format!(
                "UDP flows recovered on {}/{}: {c}; {} of the deleted would return to the failed line",
                r.uplink,
                key.family.key(),
                done.reselected
            );
            if let Some(why) = &result.error {
                message += &format!(" (stopped: {why})");
            }
            info!(uplink = %r.uplink, family = %key.family, "{message}");
            // FR-UDP-5: the trigger's log line counts the unlabelled flows
            // and names the reset command.
            if complete && done.unlabelled > 0 {
                warn!(
                    uplink = %r.uplink,
                    family = %key.family,
                    "{} {}",
                    Code::UdpUnlabelledFlows.as_str(),
                    unlabelled_texts(&r.uplink, configured, key.family, done.unlabelled).0
                );
            }
            let from = self.undeclared_names(&done.undeclared);
            if complete && !from.is_empty() {
                warn!(
                    uplink = %r.uplink,
                    family = %key.family,
                    "{} {}",
                    Code::UdpUndeclaredFlows.as_str(),
                    undeclared_texts(&r.uplink, key.family, &from).0
                );
            }
            self.pending_events.push(
                NewEvent::new(
                    EventBody::UdpFlowsRecovered {
                        counts: Some(c.clone()),
                    },
                    message,
                )
                .path(&r.uplink, key.family),
            );
            // FR-API-6: the last evaluation; the candidates without
            // provenance as a complete one counted them.
            if let Some(p) = self.paths.get_mut(key) {
                let without_provenance = if complete {
                    done.unlabelled
                } else {
                    p.recovery_last.as_ref().map_or(0, |l| l.without_provenance)
                };
                p.recovery_last = Some(status::PathRecovery {
                    at: events::now_rfc3339(),
                    counts: c.clone(),
                    without_provenance,
                });
                self.status_dirty = true;
            }
            // A cancelled evaluation judged inputs that changed: what it
            // did is counted above, the next one judges again (PK10-R8).
            let Some(f) = self.recovery.failed.get_mut(key).filter(|_| !cancelled) else {
                continue;
            };
            if complete {
                f.judged = Some(judged.clone());
                f.retry = None;
                f.refused = c.refused;
                counted.push((*key, done.unlabelled, from));
            } else {
                f.retry = Some(Instant::now() + crate::recovery::RETRY);
            }
        }
        // FR-UDP-5: changed only by a complete dump (PK10-D12).
        if !counted.is_empty() {
            let since = events::now_rfc3339();
            let objects: Vec<Object> = counted.iter().map(|(k, ..)| self.unlabelled_object(k)).collect();
            let mut new: Vec<Finding> = self
                .undeclared
                .iter()
                .filter(|f| !objects.contains(f.object()))
                .cloned()
                .collect();
            for (k, _, from) in counted.iter().filter(|(.., from)| !from.is_empty()) {
                let (summary, detail) = undeclared_texts(&r.uplink, k.family, from);
                // The counts in the summary are not material (FR-EV-1).
                let key = detail.clone();
                new.extend(
                    logged(Finding::new(
                        Code::UdpUndeclaredFlows,
                        Severity::Warning,
                        Object::path(&r.uplink, k.family),
                        summary,
                        detail,
                        since.clone(),
                    ))
                    .map(|f| f.with_substance(key)),
                );
            }
            replace_findings(&mut self.undeclared, new);
            let mut new: Vec<Finding> = self
                .unlabelled
                .iter()
                .filter(|f| !objects.contains(f.object()))
                .cloned()
                .collect();
            for (k, n) in counted.into_iter().map(|(k, n, _)| (k, n)).filter(|(_, n)| *n > 0) {
                let (summary, detail) = unlabelled_texts(&r.uplink, configured, k.family, n);
                // The counts in the summary are not material (FR-EV-1).
                let key = detail.clone();
                new.extend(
                    logged(Finding::new(
                        Code::UdpUnlabelledFlows,
                        Severity::Warning,
                        Object::path(&r.uplink, k.family),
                        summary,
                        detail,
                        since.clone(),
                    ))
                    .map(|f| f.with_substance(key)),
                );
            }
            replace_findings(&mut self.unlabelled, new);
        }
        self.status_dirty = true;
        // A pending clear goes first: re-evaluations driven by another
        // line's flapping never hold it back for long.
        self.dispatch_clear();
        self.schedule_recovery(false);
    }

    /// The name of a failed path's uplink, a removed uplink's included.
    fn failed_uplink(&self, k: &PathKey) -> Option<String> {
        self.cfg
            .uplink(k.uplink)
            .map(|u| u.name.clone())
            .or_else(|| self.recovery.failed.get(k)?.removed.as_ref().map(|r| r.uplink.clone()))
    }

    /// A failed path's object.
    fn unlabelled_object(&self, k: &PathKey) -> Object {
        Object::path(&self.failed_uplink(k).unwrap_or_default(), k.family)
    }

    /// Keeps the `udp_unlabelled_flows` and `udp_undeclared_flows`
    /// findings of the failed paths only: a path that went `up` ends its
    /// findings (design note 10 D11).
    fn set_unlabelled(&mut self) {
        if self.unlabelled.is_empty() && self.undeclared.is_empty() {
            return;
        }
        let kept: Vec<Object> = self.recovery.failed.keys().map(|k| self.unlabelled_object(k)).collect();
        let keep =
            |v: &[Finding]| -> Vec<Finding> { v.iter().filter(|f| kept.contains(f.object())).cloned().collect() };
        let (unlabelled, undeclared) = (keep(&self.unlabelled), keep(&self.undeclared));
        self.status_dirty |= replace_findings(&mut self.unlabelled, unlabelled);
        self.status_dirty |= replace_findings(&mut self.undeclared, undeclared);
    }

    /// The interfaces of an evaluation's undeclared flows, by name (an
    /// interface gone meanwhile by its index), with their counts.
    fn undeclared_names(&self, counts: &BTreeMap<u32, u64>) -> Vec<(String, u64)> {
        counts
            .iter()
            .map(|(i, n)| {
                let name = self
                    .system
                    .links
                    .get(i)
                    .map_or_else(|| format!("interface {i}"), |l| l.name.clone());
                (name, *n)
            })
            .collect()
    }

    /// FR-API-6's `udp_recovery`.
    fn recovery_status(&self) -> status::UdpRecoveryStatus {
        let reason = if self.cfg.downlinks.is_empty() {
            Some("host_mode")
        } else if !self.cfg.routing.udp_recovery {
            Some("off")
        } else {
            None
        };
        status::UdpRecoveryStatus {
            state: if reason.is_none() { "active" } else { "inactive" },
            reason,
            note: status::RECOVERY_NOTE,
            refused: self
                .recovery
                .failed
                .iter()
                .filter(|(_, f)| f.refused > 0)
                .map(|(k, f)| status::RefusedStatus {
                    uplink: self.failed_uplink(k).unwrap_or_default(),
                    family: k.family.key(),
                    entries: f.refused,
                })
                .collect(),
        }
    }

    /// The drain intent is durable: it applies now, and the command waits
    /// for the applied generation that includes it.
    fn drained(&mut self, seq: u64, result: std::result::Result<(), String>) {
        let Some(Active::Persisting {
            uplink,
            drain,
            force,
            left,
            reply,
            received,
            ..
        }) = self
            .command
            .take_if(|c| matches!(c, Active::Persisting { seq: s, .. } if *s == seq))
        else {
            return;
        };
        let name = self.cfg.uplink(uplink).map(|u| u.name.clone()).unwrap_or_default();
        if let Err(e) = result {
            error!(uplink = %name, "drain state not written: {e}");
            let _ = reply.send(Answer::error(
                ErrorCode::Internal,
                "the drain state could not be written; nothing changed",
            ));
            return self.intent_written();
        }
        let (body, verb) = if drain {
            self.drained.insert(uplink);
            (EventBody::UplinkDrained { force: Some(force) }, "drained")
        } else {
            self.drained.remove(&uplink);
            (EventBody::UplinkUndrained {}, "undrained")
        };
        self.pending_events
            .push(NewEvent::new(body, format!("uplink {name} {verb}")).uplink(&name));
        // FR-PORTAL-2: a drain ends the uplink's window.
        if drain && let Some(e) = self.portal.end_on(&name, PortalEndReason::Drained) {
            self.pending_events.push(e);
        }
        self.dirty = true;
        self.command = Some(Active::Applying {
            target: None,
            since: received,
            answer: Pending::Drain {
                uplink: name.clone(),
                drained: drain,
                left,
            },
            reply,
        });
        self.intent_written();
    }

    /// FR-PORTAL-1: opens or extends the portal-login window on `name`;
    /// every refusal comes before any change. Answered once applied, with
    /// what the state then shows (F8: the authorisation's sentence once the
    /// table holding it is installed).
    fn start_portal(
        &mut self,
        name: &str,
        length: Duration,
        at_ms: u64,
        reply: oneshot::Sender<Answer>,
        received: Instant,
    ) {
        use crate::portal::Refusal;
        // FR-KS-4: the line's sweep is recorded before the table step that
        // installs the gate, and one in progress stops.
        if let Ok(id) = crate::portal::admit(&self.cfg, &self.drained, name)
            && crate::portal::authorises(&self.cfg)
            && self.portal.window().is_none_or(|w| w.id == id)
        {
            if let Err(e) = self.sweeps.add(id) {
                let _ = reply.send(Answer::error(
                    ErrorCode::Internal,
                    format!("the portal-login window was not opened: its record could not be written: {e}"),
                ));
                return;
            }
            if let Some(s) = self.sweeping.as_ref().filter(|s| s.id == id) {
                s.cancel.cancel();
            }
        }
        let refused = match crate::portal::admit(&self.cfg, &self.drained, name)
            // FR-PORTAL-1: the end counts from the request's time, not from
            // its turn in the queue (Codex PK12C-C10).
            .and_then(|id| self.portal.request(name, id, length, at_ms, now_ms()))
        {
            Ok(e) => {
                self.pending_events.push(e);
                self.dirty = true;
                self.status_dirty = true;
                self.command = Some(Active::Applying {
                    target: None,
                    since: received,
                    answer: Pending::Portal(self.portal_answer(name)),
                    reply,
                });
                return;
            }
            Err(Refusal::NotFound) => Answer::error(ErrorCode::NotFound, format!("no uplink is named {name:?}")),
            Err(Refusal::Drained) => Answer::error(
                ErrorCode::UplinkDrained,
                format!("{name} is drained: undrain it first (polywan undrain {name}), then open the window"),
            ),
            Err(Refusal::External) => Answer::error(
                ErrorCode::KillSwitchExternal,
                "the kill switch is on in external firewall mode: the firewall you manage must authorise the line's direct traffic, so PolyWAN opens no portal-login window",
            ),
            Err(Refusal::WindowOpen(other)) => Answer::error(
                ErrorCode::WindowOpen,
                format!(
                    "a portal-login window is open on {other}: end it first with polywan portal-login {other} --end"
                ),
            ),
        };
        let _ = reply.send(refused);
    }

    /// FR-PORTAL-2: `--end` ends the window on `name`, answered once
    /// applied; without one, at once.
    fn end_portal(&mut self, name: &str, reply: oneshot::Sender<Answer>, received: Instant) {
        if !self.cfg.uplinks.iter().any(|u| u.name == name) {
            let _ = reply.send(Answer::error(
                ErrorCode::NotFound,
                format!("no uplink is named {name:?}"),
            ));
            return;
        }
        let Some(e) = self.portal.end_on(name, PortalEndReason::Ended) else {
            let _ = reply.send(Answer::json(
                StatusCode::OK,
                &crate::doc::answer::PortalLoginEndAnswer {
                    result: WriteResult::Applied,
                    uplink: name.to_owned(),
                    ended: false,
                    generation: None,
                    failed_steps: Vec::new(),
                },
            ));
            return;
        };
        self.pending_events.push(e);
        self.dirty = true;
        self.command = Some(Active::Applying {
            target: None,
            since: received,
            answer: Pending::PortalEnd {
                uplink: name.to_owned(),
            },
            reply,
        });
    }

    /// A command's answer as the state shows it when it is sent: a
    /// window's families and authorisation are those of now.
    fn refreshed(&self, answer: Pending) -> Pending {
        match answer {
            Pending::Portal(a) => Pending::Portal(self.portal_answer(&a.uplink)),
            other => other,
        }
    }

    /// The families the window on uplink `id` routes, and those it does
    /// not with their path's readiness reason (FR-PORTAL-1).
    fn portal_families(&self, id: UplinkId) -> (Vec<Family>, Vec<crate::doc::answer::PortalSuspended>) {
        let (mut routed, mut suspended) = (Vec::new(), Vec::new());
        let Some(u) = self.cfg.uplink(id) else {
            return (routed, suspended);
        };
        // Routed: the portal route through the uplink's device and its lookup
        // installed (Codex PK12C-C2); a ready path whose route is not
        // installed yet, or failed, is `installing`.
        let applied = self.applied_routing();
        let device = self
            .identification
            .device(crate::identify::Block::Uplink(id))
            .map(|d| d.index);
        for family in u.families().filter(|f| self.cfg.manages(*f)) {
            let key = PathKey { uplink: id, family };
            let installed = applied.families.get(&family).is_some_and(|f| {
                f.portal_rule && !f.portal.is_empty() && f.portal.iter().all(|h| Some(h.ifindex) == device)
            });
            let reason = match self.paths.get(&key) {
                Some(p) if p.machine.is_ready() && installed => {
                    routed.push(family);
                    continue;
                }
                Some(p) if p.machine.is_ready() => "installing",
                p => p.map_or("startup", |p| p.machine.reason().as_str()),
            };
            suspended.push(crate::doc::answer::PortalSuspended {
                family,
                reason: reason.to_owned(),
            });
        }
        (routed, suspended)
    }

    /// With the kill switch on in managed mode: whether the installed
    /// table holds the window's authorisation, unexpired (FR-KS-4, read
    /// from the applied routing only, CG-R12); `None` without it.
    fn portal_authorised(&self, id: UplinkId) -> Option<bool> {
        crate::portal::authorises(&self.cfg).then(|| {
            self.applied_routing()
                .windows
                .is_some_and(|w| w.contains_key(&nft::portal_set(id)))
        })
    }

    /// The answer of a window opened or extended on `uplink`, as the state
    /// shows it now (FR-PORTAL-1).
    fn portal_answer(&self, uplink: &str) -> crate::doc::answer::PortalLoginAnswer {
        let now = now_ms();
        let w = self.portal.window().filter(|w| w.uplink == uplink);
        let (routed, suspended) = w.map(|w| self.portal_families(w.id)).unwrap_or_default();
        crate::doc::answer::PortalLoginAnswer {
            result: WriteResult::Applied,
            uplink: uplink.to_owned(),
            end: crate::portal::wall(w.map_or(now, |w| w.end_ms), now),
            routed,
            suspended,
            direct_traffic_allowed: w.and_then(|w| self.portal_authorised(w.id)),
            generation: None,
            failed_steps: Vec::new(),
        }
    }

    /// FR-API-6's `portal_login` (FR-PORTAL-3).
    fn portal_status(&self) -> Option<status::PortalStatus> {
        let w = self.portal.window()?;
        let a = self.portal_answer(&w.uplink);
        Some(status::PortalStatus {
            uplink: a.uplink,
            end: a.end,
            routed: a.routed,
            suspended: a.suspended,
            direct_traffic: (a.direct_traffic_allowed == Some(true))
                .then(|| "direct traffic through this line allowed for the portal-login window".to_owned()),
        })
    }

    /// FR-PORTAL-2: the window ends at its end on `CLOCK_BOOTTIME`, also
    /// when a suspend passed it.
    fn check_portal(&mut self) {
        if let Some(e) = self.portal.expire(now_ms()) {
            self.pending_events.push(e);
            self.dirty = true;
            self.status_dirty = true;
        }
    }

    /// The windows of the table (FR-KS-4, FR-KS-10): the bootstrap windows
    /// and the portal-login window's authorisation.
    fn table_windows(&self) -> Vec<nft::Window> {
        let mut v = self.windows.windows();
        v.extend(self.portal.nft_window(&self.cfg));
        v
    }

    /// Answers the command in progress once applied, or once it waited too
    /// long.
    fn check_command(&mut self) {
        // FR-API-4: a reset still running at its bound goes on.
        if let Some(r) = self.resetting.as_mut()
            && r.since.elapsed() >= crate::api::RESET_WAIT
            && let Some(reply) = r.reply.take()
        {
            let _ = reply.send(Answer::error(
                ErrorCode::Busy,
                "the reset was taken and is still running after 60 s; its counts will be in the udp_flows_reset event",
            ));
        }
        if let Some(Active::Clearing { since, .. }) = &self.command {
            if since.elapsed() >= COMMAND_WAIT
                && let Some(Active::Clearing { key, number, reply, .. }) = self.command.take()
            {
                let why = "the conntrack label clear is still running, or waits for PolyWAN's table to be applied or for a UDP flow reset to end; PolyWAN completes it by itself, and the same forget command reports its outcome";
                let _ = reply.send(forget_incomplete(&key, number, why.to_owned(), None));
            }
            return;
        }
        let Some(Active::Applying { target, since, .. }) = &self.command else {
            return;
        };
        let applied = target.is_some_and(|t| self.applied_generation >= t)
            && !matches!(
                &self.command,
                Some(Active::Applying {
                    answer: Pending::Reload {
                        handshakes: Some(_),
                        ..
                    },
                    ..
                })
            );
        if !applied && since.elapsed() < COMMAND_WAIT {
            return;
        }
        let Some(Active::Applying {
            target, answer, reply, ..
        }) = self.command.take()
        else {
            return;
        };
        let answer = self.refreshed(answer);
        let answer = if applied {
            // AS-46: a crash can be injected right before the answer.
            let _ = crate::test_hooks::step(answer.step());
            answer.answer(Some(target.unwrap_or_default()), Vec::new())
        } else {
            Answer::error(
                ErrorCode::Busy,
                format!(
                    "taken, not yet applied (generation {}); PolyWAN keeps applying it",
                    target.unwrap_or_default()
                ),
            )
        };
        let _ = reply.send(answer);
    }

    /// E1: the committed reloads whose application completed (the applied
    /// generation includes them, the handshakes are confirmed).
    fn check_reload_applied(&mut self) {
        let applied = self.applied_generation;
        let done: Vec<_> = self
            .reload_applying
            .extract_if(.., |r| r.handshakes.is_none() && r.target.is_some_and(|t| applied >= t))
            .collect();
        for r in done {
            self.reload_applied(r, false);
        }
    }

    /// Emits `config_reloaded` for the reload `r`: `superseded`, or
    /// `partial` with its failed steps, which `last_reload` then shows
    /// (FR-EV-1, FR-API-6), or `applied`.
    fn reload_applied(&mut self, r: ReloadApplication, superseded: bool) {
        let (reason, message) = if superseded {
            (
                crate::doc::ReloadOutcome::Superseded,
                "the configuration was reloaded, then replaced by a later reload before it was applied; the later reload has its own outcome".to_owned(),
            )
        } else if r.steps.is_empty() {
            (
                crate::doc::ReloadOutcome::Applied,
                "the configuration was reloaded and applied".to_owned(),
            )
        } else {
            if let Some(l) = &mut self.last_reload
                && self.last_reload_id == Some(r.id)
            {
                l.result = ReloadResult::Partial;
                self.status_dirty = true;
            }
            let n = r.steps.len();
            (
                crate::doc::ReloadOutcome::Partial,
                format!(
                    "the configuration was reloaded; {n} step{} failed, which PolyWAN retries: see polywan status",
                    if n == 1 { "" } else { "s" }
                ),
            )
        };
        self.pending_events.push(NewEvent::new(
            EventBody::ConfigReloaded {
                old: r.old,
                new: r.new,
                reason,
                failed_steps: r.steps,
                added: r.added,
                removed: r.removed,
                handed_back: r.handed_back,
            },
            message,
        ));
    }

    /// A health transition of a path: its since, the log line, the event and
    /// its total (FR-MET-2).
    /// `link`: the link state before and after with the failed route
    /// installation, when the transition comes from a readiness change;
    /// otherwise the state last reported, unchanged.
    fn transitioned(&mut self, key: PathKey, t: health::Transition, link: Option<(LinkChange, Option<RouteFailure>)>) {
        let mut in_use = false;
        if let Some(p) = self.paths.get_mut(&key) {
            p.since_ms = now_ms();
            in_use = p.role == Some(Role::InUse);
            // FR-PROBE-6: a new `down` episode, or none while `up`; a batch
            // running is cancelled with the finding it would give.
            p.batch = match t.to {
                health::State::Down => crate::batch::Batch::down(std::time::Instant::now()),
                health::State::Up => crate::batch::Batch::default(),
            };
            if let Some((prober, _)) = &mut p.prober {
                prober.cancel_batch();
            }
        }
        // FR-PROBE-4: a path in use going `down` (failed rounds, a loss of
        // carrier, interface or readiness) probes the standby paths of its
        // family once.
        if in_use && t.to == health::State::Down {
            self.probe_standby(key.family);
        }
        // The line keeps its own fields (the uplink's id, the states):
        // the central line skips this type (E9).
        info!(uplink = key.uplink.get(), family = %key.family, from = ?t.from, to = ?t.to, reason = %t.reason, "path state changed");
        crate::metrics::Totals::count(
            &mut self.totals().transitions,
            (key.uplink, key.family, HealthState::from(t.to)),
        );
        if let Some(u) = self.cfg.uplink(key.uplink) {
            let (link, failure) = link.unwrap_or_else(|| {
                let l = self.paths.get(&key).and_then(|p| p.link.clone()).unwrap_or_default();
                (LinkChange { old: l.clone(), new: l }, None)
            });
            self.pending_events
                .push(path_event(&u.name, key.family, t, link, failure));
            // FR-MAIL-3: a line back by a passed round accelerates email's
            // retries; FR-MAIL-5: a path back after an outage's end.
            if t.to == health::State::Up {
                let by_round = t.reason == health::Reason::ProbesRecovered;
                let coalesce = crate::mail::notify_coalesce(&self.cfg.notify);
                self.outages
                    .came_back(&u.name, key.family, by_round, crate::mail::now(), coalesce);
            }
        }
    }

    /// FR-MAIL-5: an outage's start or end, decided after each step once
    /// readiness is reached (`daemon_started` emitted).
    fn check_outage(&mut self) {
        if self.started_event.is_some() {
            return;
        }
        let paths: Vec<crate::outage::PathView<'_, PathKey>> = self
            .paths
            .iter()
            .filter_map(|(k, p)| {
                Some(crate::outage::PathView {
                    key: *k,
                    uplink: self.cfg.uplink(k.uplink)?.name.as_str(),
                    family: k.family,
                    up: p.machine.is_up(),
                })
            })
            .collect();
        let events = self.outages.check(&paths, crate::mail::now);
        self.pending_events.extend(events);
    }

    /// What the email notifier shows, into the status and its findings
    /// (FR-MAIL-3, FR-MAIL-5; FR-API-8's `email_failing`,
    /// `email_state_not_persisted`, `email_state_unreadable`).
    fn read_mail_status(&mut self) {
        let Some(rx) = &mut self.mail_status else { return };
        if !rx.has_changed().unwrap_or(false) {
            return;
        }
        let m = rx.borrow_and_update().clone();
        let since = events::now_rfc3339();
        let state_file = self.state_dir.path.join(crate::mail::persist::FILE);
        let mut found = Vec::new();
        if let Some(t) = m.failing_since {
            found.extend(logged(Finding::new(
                Code::EmailFailing,
                Severity::Warning,
                Object::daemon(),
                format!(
                    "email cannot be sent since {}: {} delayed, retried every 15 minutes",
                    crate::mail::body::time(t),
                    crate::mail::body::plural(m.delayed, "notification", "notifications")
                ),
                "Check the mail program (notify.email.sendmail) and its configuration: it did not accept the last attempt, and its error is in the log (journalctl -u polywan); polywan notify-test tries it now. PolyWAN keeps the notifications and sends them as one message once the mail program accepts it: retries come 1, 5 and 15 minutes after the first failure, then every 15 minutes, and at once when a line comes back.",
                crate::mail::body::time(t),
            )));
        }
        if m.not_persisted {
            found.extend(logged(Finding::new(
                Code::EmailStateNotPersisted,
                Severity::Warning,
                Object::daemon(),
                "the email state cannot be saved: delayed notifications would not survive a restart",
                format!(
                    "Check that the state directory is writable and has free space: writing {} failed, and the error is in the log (journalctl -u polywan). PolyWAN keeps trying, and notifications are still sent meanwhile.",
                    state_file.display()
                ),
                since.clone(),
            )));
        }
        if m.unreadable {
            found.extend(logged(Finding::new(
                Code::EmailStateUnreadable,
                Severity::Warning,
                Object::daemon(),
                "the saved email state could not be read at startup and was ignored",
                format!(
                    "Nothing to do: PolyWAN writes a new {} and this warning lasts until the next start. The notifications and outage records that file held are lost; the log (journalctl -u polywan) says why it could not be read.",
                    state_file.display()
                ),
                since,
            )));
        }
        replace_findings(&mut self.mail_findings, found);
        self.mail_shown = m;
        self.status_dirty = true;
    }

    /// `hook_user_invalid` while the hooks notifier finds `hook_user`
    /// resolving to UID 0 or GID 0 (FR-HOOK-3).
    fn read_hook_user(&mut self) {
        let Some(rx) = &mut self.hook_user else { return };
        if !rx.has_changed().unwrap_or(false) {
            return;
        }
        let invalid = rx.borrow_and_update().clone();
        let since = events::now_rfc3339();
        let found = invalid
            .and_then(|why| {
                logged(Finding::new(
                    Code::HookUserInvalid,
                    Severity::Warning,
                    Object::setting("notify.hook_user"),
                    format!("no hook runs: {why}"),
                    format!(
                        "Set notify.hook_user to an account without UID 0 whose primary group is not GID 0, such as nobody, or give the account {:?} another UID and primary group; then run polywan reload. Hooks run again as soon as the account resolves correctly.",
                        self.cfg.notify.hook_user
                    ),
                    since,
                ))
            })
            .into_iter()
            .collect();
        self.status_dirty |= replace_findings(&mut self.hook_findings, found);
    }

    /// Publishes the status, then emits the events of the step in order,
    /// damped (FR-EV-4): a finding is in the status no later than its
    /// lifecycle event is released (FR-API-7).
    fn flush_events(&mut self) {
        self.read_mail_status();
        self.read_hook_user();
        self.check_outage();
        // A step with events changed what the status shows (an outage's
        // start, for one), whether or not its producer marked it.
        if std::mem::take(&mut self.status_dirty) || !self.pending_events.is_empty() {
            self.publish_status();
        }
        self.emit_pending();
        // FR-MAIL-5: the outage decisions reach the email notifier after
        // the step's events are queued (Codex PK13B-C20).
        self.outages.publish();
        if std::mem::take(&mut self.status_dirty) {
            self.publish_status();
            // What this publication derived leaves in the same step.
            self.emit_pending();
        }
    }

    /// Emits the pending events through the damper, and the held ones now
    /// due (FR-EV-4).
    fn emit_pending(&mut self) {
        let now = Instant::now();
        let mut emitted: Vec<NewEvent> = std::mem::take(&mut self.pending_events)
            .into_iter()
            .filter_map(|e| self.damper.admit(e, now))
            .collect();
        emitted.extend(self.damper.due(now));
        if !emitted.is_empty() {
            for e in emitted {
                log_event(&e);
                let damped = crate::damp::damped_key(&e);
                self.bus.emit(e);
                // FR-EV-4: the 10 s from the event's time, taken by the
                // bus (AS-87).
                if let Some(k) = damped {
                    self.damper.emitted(&k, Instant::now());
                }
            }
            let dropped = self.bus.dropped();
            if dropped != self.totals().events_dropped {
                self.totals().events_dropped = dropped;
                self.status_dirty = true;
            }
        }
    }

    /// Publishes the status snapshot: the overall status, its reasons, the
    /// features and the incidents derived from every active finding
    /// (FR-API-6, FR-API-7), with `status_degraded` or `status_recovered`
    /// queued on the overall transition (FR-EV-1).
    fn publish_status(&mut self) {
        let wall = std::time::SystemTime::now();
        let now = events::rfc3339(wall);
        let offload = self.offload_published();
        let mut findings = self.findings(&offload.findings);
        status::order(&mut findings);
        let detections = self.detections.observe(&findings, Instant::now());
        self.offload_findings(&findings);
        if let Some(degraded) = self.incidents.observe(&findings, &now) {
            self.status_since = now;
            if degraded {
                let reasons = reasons(&findings);
                let words: Vec<String> = reasons.iter().map(|c| c.as_str().to_owned()).collect();
                self.pending_events.push(NewEvent::new(
                    EventBody::StatusDegraded { new: words.clone() },
                    format!("status degraded ({})", words.join(", ")),
                ));
            } else {
                self.pending_events.push(NewEvent::new(
                    EventBody::StatusRecovered { new: Vec::new() },
                    "status ok".to_owned(),
                ));
            }
        }
        self.pending_events.extend(detections);
        let s = Arc::new(self.snapshot(findings, offload));
        self.status_line = s.status.summary.as_str().to_owned();
        self.status.send_replace(s);
    }

    /// FR-EV-2: the findings whose lifecycle is `offload_changed` (its
    /// reasons and the scanner's rule findings), diffed by code and object,
    /// carried by the step's `offload_changed`, or by one of their own when
    /// only they changed (the state then reported as it was). While the
    /// state has a transition not yet reported (its first report, or
    /// reasons changed since the last one), the changes wait for that
    /// transition's event, which the next offload plan emits: an event of
    /// their own would spend the damper's first event and delay the state
    /// change by 10 s (FR-EV-4; AS-74's suspension at startup on min).
    fn offload_findings(&mut self, findings: &[Finding]) {
        let current = events::substances(
            findings
                .iter()
                .filter(|f| f.code().meta().lifecycle == Some(crate::doc::EventType::OffloadChanged)),
        );
        if current == self.offload_reported {
            return;
        }
        let has_event = self
            .pending_events
            .iter()
            .any(|e| e.body.event_type() == crate::doc::EventType::OffloadChanged);
        if !has_event {
            let rt = &self.offload;
            let inactive = match rt.plan.as_ref() {
                Some(p) => p.inactive.clone(),
                None => crate::offload::inactive(&self.cfg, rt.kernel.as_ref()),
            };
            if rt
                .state
                .unreported(self.cfg.routing.flow_offload, inactive.as_ref(), rt.removal_failed)
            {
                return;
            }
        }
        let changes = events::finding_changes(&self.offload_reported, &current);
        self.offload_reported = current;
        let pending = self
            .pending_events
            .iter_mut()
            .rev()
            .find(|e| e.body.event_type() == crate::doc::EventType::OffloadChanged);
        match pending {
            Some(e) => e.findings = changes,
            None => {
                let state = self.offload.state.reported().cloned();
                let codes: Vec<&str> = changes.iter().map(|c| c.code.as_str()).collect();
                self.pending_events.push(NewEvent {
                    findings: changes.clone(),
                    ..NewEvent::new(
                        EventBody::OffloadChanged {
                            old: state.clone(),
                            new: state,
                            changes: None,
                        },
                        format!("offload findings changed: {}", codes.join(", ")),
                    )
                    .object(Object::new(ObjectKind::Offload, "offload"))
                });
            }
        }
    }

    /// Offload's published section and findings.
    fn offload_published(&mut self) -> crate::offload::status::Published {
        let applied = self.nft_applied.as_ref().and_then(|(t, _)| t.flowtable.as_ref());
        if let Some(ft) = applied {
            self.offload.evidence_sets.refresh(ft);
        }
        crate::offload::status::published(&self.offload, &self.cfg, applied, &events::rfc3339(self.started))
    }

    /// Every active runtime finding, offload's (`offload`) included.
    fn findings(&self, offload: &[Finding]) -> Vec<Finding> {
        self.config_findings
            .iter()
            .chain(&self.file_findings)
            .chain(self.nft_findings.all())
            .chain(&self.conditions)
            .chain(&self.overlays.findings)
            .chain(&self.route_findings)
            .chain(&self.socket_findings)
            .chain(&self.connect_findings)
            .chain(&self.manager_findings)
            .chain(&self.group_findings)
            .chain(&self.endpoint_findings)
            .chain(&self.tailscale_findings)
            .chain(&self.mail_findings)
            .chain(&self.hook_findings)
            .chain(&self.unlabelled)
            .chain(&self.undeclared)
            .chain(&self.identity_findings)
            .chain(&self.gateway_findings)
            .chain(&self.bindings.1)
            .chain(offload)
            .cloned()
            .collect()
    }

    /// IMPL-10: `READY=1` once the listeners are open and the initial
    /// reconciliation attempt completed or reported a failure, nothing of
    /// it in flight; `STATUS=` when the summary changes.
    fn notify_systemd(&mut self) {
        let Some(n) = self.notifier.as_ref() else {
            return;
        };
        let ready = self.ready();
        let pending = n
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update(ready, &self.status_line);
        self.notify_retry = pending.then(|| Instant::now() + NOTIFY_RETRY);
    }

    /// Readiness (IMPL-10): the initial reconciliation attempt completed or
    /// reported a failure, nothing of it in flight.
    fn ready(&self) -> bool {
        self.attempted
            && !self.installing
            && self.nft_flight.as_ref().is_none_or(NftFlight::retire_only)
            && self.relinquish.is_none()
            && self.sysctls_flight.is_empty()
    }

    /// FR-EV-1: `daemon_started` once readiness is reached, with or without
    /// systemd, before `READY=1` (Codex PK13-D7).
    fn announce_start(&mut self) {
        if self.started_event.is_some() && self.ready() {
            self.pending_events.extend(self.started_event.take());
            self.flush_events();
        }
    }

    /// A heartbeat token (IMPL-12): acknowledged at once, unless an `nft`
    /// process group PolyWAN started is past its deadline, a wait that
    /// holds every nftables change back (Codex PK13-D3); then held until
    /// none is.
    fn heartbeat_token(&mut self, t: crate::heartbeat::Token) {
        if nftctl::overdue() {
            self.held_token = Some(t);
        } else {
            t.ack();
        }
    }

    /// Acknowledges a held token once no `nft` process group is overdue.
    fn release_token(&mut self) {
        if let Some(t) = self.held_token.take_if(|_| !nftctl::overdue()) {
            t.ack();
        }
    }

    /// The status of FR-API-6 with every active finding (`findings`, in
    /// FR-API-6's order) and offload's section.
    fn snapshot(&self, findings: Vec<Finding>, offload: crate::offload::status::Published) -> Status {
        let wall = std::time::SystemTime::now();
        let boot_now = now_ms();
        let since = |ms: u64| events::rfc3339(wall - Duration::from_millis(boot_now.saturating_sub(ms)));
        // Every managed family, also before its set first changes, and none
        // that a reload stopped managing.
        let mut active_sets = BTreeMap::new();
        for family in Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)) {
            let set = self.active.get(&family).into_iter().flatten();
            active_sets.insert(family.key(), self.cfg.uplink_names(set));
        }
        let kill_switch = self.kill_switch_status();
        let udp_recovery = self.recovery_status();
        let udp_in_effect = udp_recovery.state == "active";
        let features = status::features(&findings, |feature| match feature {
            Feature::Offload => offload.section.state == "inactive",
            Feature::UdpRecovery => udp_recovery.state == "inactive",
            Feature::KillSwitch => kill_switch.state == "off",
            Feature::Overlays => self.cfg.overlays.is_empty(),
            Feature::Groups => self.cfg.config.groups().is_empty(),
            Feature::Notifications => self.cfg.notify.email.is_none() && self.cfg.notify.hooks.is_empty(),
        });
        let reasons = reasons(&findings);
        let state = if reasons.is_empty() {
            status::StatusState::Ok
        } else {
            status::StatusState::Degraded
        };
        let summary = status::summary_line(state, &findings, &active_sets);
        Status {
            daemon: status::DaemonSection {
                version: env!("CARGO_PKG_VERSION"),
                instance: self.bus.instance().to_owned(),
                started: events::rfc3339(self.started),
                uptime_seconds: status::Uptime(Some(self.started_at)),
                previous_run: self.previous_run.clone(),
                config_digest: self.cfg.digest.clone(),
                generation: status::Generations {
                    desired: self.desired_generation,
                    applied: self.applied_generation,
                },
                last_reload: self.last_reload.clone(),
                mode: if self.cfg.config.host_mode() {
                    status::Mode::Host
                } else {
                    status::Mode::Router
                },
                firewall: self.cfg.firewall.mode,
            },
            status: status::OverallStatus {
                state,
                reasons,
                since: self.status_since.clone(),
                summary,
            },
            features,
            findings: status::FindingsSection {
                active: findings.into_iter().collect(),
                incidents: self.incidents.published(),
            },
            uplinks: self
                .cfg
                .uplinks
                .iter()
                .map(|u| {
                    let block = crate::identify::Block::Uplink(u.id);
                    let (interface, identity) =
                        status::IdentityStatus::of(&self.identification, block, self.identity_was_seen(block));
                    status::UplinkStatus {
                        name: u.name.clone(),
                        id: u.id.get(),
                        offload: interface.as_ref().and_then(|i| offload.interfaces.get(i).cloned()),
                        interface,
                        identity,
                        drained: self.drained.contains(&u.id),
                    }
                })
                .collect(),
            downlinks: self
                .cfg
                .downlinks
                .iter()
                .enumerate()
                .map(|(k, _)| {
                    let block = crate::identify::Block::Downlink(k);
                    let (interface, identity) =
                        status::IdentityStatus::of(&self.identification, block, self.identity_was_seen(block));
                    status::DownlinkStatus {
                        offload: interface.as_ref().and_then(|i| offload.interfaces.get(i).cloned()),
                        interface,
                        identity,
                    }
                })
                .collect(),
            paths: self
                .paths
                .iter()
                .filter_map(|(k, p)| {
                    let u = self.cfg.uplink(k.uplink)?;
                    let d = p.discovered.as_ref();
                    let ready = d.and_then(|d| d.ready.as_ref().ok());
                    Some(status::PathStatus {
                        uplink: u.name.clone(),
                        family: k.family.key(),
                        state: p.machine.state().into(),
                        reason: p.machine.reason().into(),
                        since: since(p.since_ms),
                        ready: p.machine.is_ready(),
                        readiness_reason: (!p.machine.is_ready())
                            .then(|| p.machine.reason().readiness())
                            .flatten(),
                        active: self.active.get(&k.family).is_some_and(|set| set.contains(&k.uplink)),
                        source: ready.map(|r| r.source),
                        gateway: ready.and_then(|r| r.gateway),
                        gateway_origin: ready.and_then(|r| r.gateway).map(|_| {
                            if d.is_some_and(|d| d.retained.is_some()) {
                                "retained"
                            } else if d.is_some_and(|d| d.automatic) {
                                "discovered"
                            } else {
                                "configured"
                            }
                        }),
                        retained_beside: d
                            .and_then(|d| d.retained.clone())
                            .filter(|_| ready.is_some_and(|r| r.gateway.is_some())),
                        addresses: d
                            .map(|d| d.local_addresses.iter().copied().collect())
                            .unwrap_or_default(),
                        statistics: (&p.stats).into(),
                        probing: {
                            let [normal, standby, fast, immediate] = p.rounds;
                            let in_use = p.role == Some(Role::InUse);
                            status::Probing {
                                role: p.role.filter(|_| p.machine.is_ready()).map(Role::as_str),
                                cadence: p.prober.as_ref().map(|(_, s)| s.cadence().as_str()),
                                last_round: p.last_round.map(events::rfc3339),
                                last_round_passed: p.last_passed,
                                last_round_at: p.last_round,
                                rounds: status::Rounds {
                                    normal,
                                    standby,
                                    fast,
                                    immediate,
                                },
                                standby_interval_seconds: u.health.standby_interval.as_secs_f64(),
                                failed_rounds: p.machine.failures(),
                                passed_rounds: p.machine.passes(),
                                suspected: in_use && suspected(&p.machine),
                            }
                        },
                        violated: p.violated.clone(),
                        udp_recovery: p.recovery_last.clone().filter(|_| udp_in_effect),
                    })
                })
                .collect(),
            active_sets,
            bindings: self.bindings.0.clone(),
            overlays: self.overlay_status(),
            vpn_default: self.vpn.published().map(|(f, p)| (f.key(), p.clone())).collect(),
            kill_switch,
            udp_recovery,
            offload: offload.section,
            portal_login: self.portal_status(),
            notifications: self.notifications_status(),
            groups: crate::groups::report::status(&self.groups_view),
            selections: self
                .cfg
                .selections
                .iter()
                .map(|s| status::SelectionStatus {
                    key: s.key.to_string(),
                    number: s.number.get(),
                    uplinks: self.cfg.uplink_names(&s.tiers.concat()),
                    families: Family::ALL
                        .into_iter()
                        .filter_map(|f| {
                            let sel = self.selected.get(&(s.number, f))?;
                            Some((f.key(), self.selected_status(s.number, f, sel)))
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    /// FR-API-6's `notifications` (FR-MAIL-3, FR-MAIL-5, FR-EV-3).
    fn notifications_status(&self) -> status::NotificationsStatus {
        let m = &self.mail_shown;
        status::NotificationsStatus {
            email: self.cfg.notify.email.as_ref().map(|_| status::EmailStatus {
                delayed: m.delayed,
                failing_since: m.failing_since.map(crate::mail::body::time),
                last_attempt_failed: m.failing_since.is_some(),
                state_persisted: !m.not_persisted,
            }),
            outage: self.outages.active().map(|start| status::OutageStatus {
                start: crate::mail::body::time(start),
                down: self.outages.down(),
            }),
            dropped: self.bus.dropped().into_iter().collect(),
        }
    }

    /// FR-API-6's `overlays`, in declaration order.
    fn overlay_status(&self) -> Vec<status::OverlayStatus> {
        self.overlays
            .current
            .iter()
            .filter_map(|o| {
                let p = self.overlays.published(&o.interface)?;
                Some(status::OverlayStatus {
                    interface: o.interface.clone(),
                    kind: o.outcome.kind().map(crate::overlay::Kind::as_str),
                    id: o.id.get(),
                    derivation: p.derivation,
                    finding: p.finding,
                    reason: p.reason,
                    selector: p.selector.clone(),
                    table: p.table,
                    families: p
                        .families
                        .iter()
                        .map(|(f, st)| {
                            let rejecting = o
                                .offers
                                .iter()
                                .find(|(fam, _)| fam.key() == *f)
                                .map(|(_, offer)| offer.rejecting.iter().map(ToString::to_string).collect())
                                .unwrap_or_default();
                            (
                                *f,
                                status::OverlayFamily {
                                    coverage: st.coverage,
                                    default_route: st.default_route,
                                    rejecting,
                                    usable: st.usable,
                                },
                            )
                        })
                        .collect(),
                    waiting: self.overlays.waiting(&self.cfg, &o.interface),
                })
            })
            .collect()
    }

    /// The groups task's snapshot (FR-GRP-1, FR-GRP-2): findings, events,
    /// degradation reasons, metrics.
    fn groups_published(&mut self, p: crate::groups::runtime::Published) {
        use crate::groups::report;
        for f in &p.new_failures {
            self.pending_events.push(report::event(f));
        }
        self.pending_events
            .extend(report::not_followed_events(&self.groups_view, &p.snapshot));
        if report::manager_lost(&p.snapshot) && !report::manager_lost(&self.groups_view) {
            warn!(
                "the system manager is not reachable: the groups selected by unit keep their attachments, and are resolved again once it answers"
            );
        }
        let since = events::now_rfc3339();
        let found = report::findings(&p.snapshot, &since);
        self.status_dirty |= replace_findings(&mut self.group_findings, found);
        // FR-GRP-2, FR-REC-5: a failed `Manager.Reload()` is a failed step
        // of kind `systemd`: logged, counted, an `apply_failed` event.
        for f in p.confirmed.iter().flat_map(|(_, failed)| failed) {
            if let crate::groups::effective::Failed::ManagerReload(e) = f {
                let count = crate::metrics::Totals::count(&mut self.totals().apply_failures, FailureKind::Systemd);
                error!(
                    kind = "systemd",
                    failures = count,
                    "apply_failed: Manager.Reload() failed: {e}"
                );
                self.pending_events
                    .push(failure_event("Manager.Reload()", FailureKind::Systemd, None, None));
            }
        }
        if let Some((seq, failed)) = &p.confirmed
            && let Some(i) = self.reload_applying.iter().position(|r| r.handshakes == Some(*seq))
        {
            let r = &mut self.reload_applying[i];
            r.handshakes = None;
            r.steps
                .extend(failed.iter().filter_map(report::failed_step).map(|f| ReloadStep {
                    code: f.code(),
                    object: f.object().clone(),
                    operation: f.summary().to_owned(),
                    errno: None,
                }));
            // A failed handshake step makes it partial at once, as its answer.
            if !r.steps.is_empty() {
                let r = self.reload_applying.remove(i);
                self.reload_applied(r, false);
            }
        }
        if let Some((seq, failed)) = &p.confirmed
            && let Some(Active::Applying {
                answer:
                    Pending::Reload {
                        handshakes: waiting @ Some(_),
                        handshake_steps,
                        ..
                    },
                ..
            }) = &mut self.command
            && *waiting == Some(*seq)
        {
            *waiting = None;
            *handshake_steps = failed.iter().filter_map(report::failed_step).collect();
        }
        self.totals.lock().unwrap_or_else(|e| e.into_inner()).group_failures = p.snapshot.failures_total.clone();
        self.groups_view = p.snapshot;
        self.status_dirty = true;
    }

    /// The managers' reader read NetworkManager (design note 9 D14).
    fn managers_read(&mut self, v: crate::managers::View) {
        let portals = |v: &crate::managers::View| -> BTreeSet<String> {
            v.network_manager
                .as_ref()
                .and_then(|n| n.devices.as_ref())
                .into_iter()
                .flatten()
                .filter(|(_, d)| d.portal())
                .map(|(i, _)| i.clone())
                .collect()
        };
        if self.managers.network_manager.as_ref().and_then(|n| n.ppp.as_ref())
            != v.network_manager.as_ref().and_then(|n| n.ppp.as_ref())
            // FR-PROBE-6: `ping_unanswered` waits for no portal.
            || portals(&self.managers) != portals(&v)
        {
            // FR-OFL-3's identification of the PPP devices.
            self.dirty = true;
        }
        self.managers_stale.retain(|_, g| *g > v.generation);
        self.managers = v;
        self.refresh_connect();
        self.refresh_managers();
    }

    /// The uplink's device as NetworkManager shows it (by its current IP
    /// interface, PK12-D12); `None` when unknown.
    fn nm_device(&self, uplink: UplinkId) -> Option<&crate::managers::Device> {
        // A matched device only: an absent interface-identified uplink has
        // its configured name but no device (Codex PK12C-C6); a new
        // incarnation's evidence comes from a read started after it (C12).
        let name = &self.identification.device(crate::identify::Block::Uplink(uplink))?.name;
        if self.stale_evidence(uplink) {
            return None;
        }
        self.managers.network_manager.as_ref()?.devices.as_ref()?.get(name)
    }

    /// Whether the managers' view predates the uplink's device incarnation
    /// (Codex PK12C-C12, C15).
    fn stale_evidence(&self, uplink: UplinkId) -> bool {
        self.identification
            .device(crate::identify::Block::Uplink(uplink))
            .and_then(|d| self.managers_stale.get(&d.name))
            .is_some_and(|g| *g > self.managers.generation)
    }

    /// FR-PORTAL-3's `portal_detected` and FR-COEX-5's
    /// `provider_resolver_unpinned`, from the managers' view and the
    /// current identification: at each read and each pass.
    fn refresh_managers(&mut self) {
        let since = events::now_rfc3339();
        let mut found = Vec::new();
        for u in &self.cfg.uplinks {
            if self.nm_device(u.id).is_some_and(crate::managers::Device::portal) {
                let (summary, detail) = crate::portal::detected_texts(&u.name);
                found.extend(logged(Finding::new(
                    Code::PortalDetected,
                    Severity::Info,
                    Object::new(ObjectKind::Uplink, &u.name),
                    summary,
                    detail,
                    since.clone(),
                )));
            }
        }
        for (id, servers) in crate::managers::unpinned(&self.cfg, &self.identification, &self.system, &self.managers) {
            let Some(u) = self.cfg.uplink(id) else { continue };
            // A new incarnation takes no evidence older than it, from any
            // source (Codex PK12C-C12, C15).
            if self.stale_evidence(id) {
                continue;
            }
            let (summary, detail) = crate::managers::unpinned_texts(&u.name, &servers);
            found.extend(logged(Finding::new(
                Code::ProviderResolverUnpinned,
                Severity::Info,
                Object::new(ObjectKind::Uplink, &u.name),
                summary,
                detail,
                since.clone(),
            )));
        }
        self.status_dirty |= replace_findings(&mut self.manager_findings, found);
    }

    /// FR-KS-13's findings: NetworkManager's connectivity check under the
    /// kill switch; overlays that keep failing to connect.
    fn refresh_connect(&mut self) {
        let mut findings = Vec::new();
        if self.cfg.routing.overlay_kill_switch {
            let since = events::now_rfc3339();
            let check = self
                .managers
                .network_manager
                .as_ref()
                .is_some_and(crate::managers::NetworkManager::checks_connectivity);
            if check {
                let (summary, detail) = crate::managers::CONNECTIVITY_CHECK_BLOCKED;
                findings.extend(logged(Finding::new(
                    Code::ConnectivityCheckBlocked,
                    Severity::Info,
                    Object::daemon(),
                    summary,
                    detail,
                    since.clone(),
                )));
            }
            // The line, once the transport's entries name one (design
            // note 10 D13); a lookup whose device read changed meanwhile
            // is done again (PK10-D15).
            let failing = self.overlays.not_connecting(std::time::Instant::now());
            self.transport_lines
                .retain(|i, _| failing.iter().any(|n| n.interface == *i));
            let mut lookup = None;
            for n in failing {
                let line = match self.transport_lines.get(&n.interface) {
                    _ if n.listen_port.is_none() || n.endpoints.is_empty() => None,
                    Some(c) if c.key == n => {
                        let stale = c.generation != self.applied_generation || c.at.elapsed() >= LINE_REFRESH;
                        if stale && Instant::now() >= c.retry {
                            lookup.get_or_insert_with(|| n.clone());
                        }
                        c.line.clone()
                    }
                    _ => {
                        lookup.get_or_insert_with(|| n.clone());
                        None
                    }
                };
                let (summary, detail) = crate::overlay::track::not_connecting_texts(&n.interface, line.as_deref());
                findings.extend(logged(Finding::new(
                    Code::OverlayNotConnecting,
                    Severity::Info,
                    Object::new(ObjectKind::Overlay, &n.interface),
                    summary,
                    detail,
                    since.clone(),
                )));
            }
            if let Some(n) = lookup {
                self.lookup_transport(n);
            }
        } else {
            self.transport_lines.clear();
        }
        self.status_dirty |= replace_findings(&mut self.connect_findings, findings);
    }

    /// Looks a not-connecting overlay's transport entries up in the
    /// conntrack lane (FR-KS-13, design note 10 D13), one at a time.
    fn lookup_transport(&mut self, n: crate::overlay::track::NotConnecting) {
        let Some(listen_port) = n.listen_port else {
            return;
        };
        if self.transport_flight.is_some() {
            return;
        }
        let seq = self.next_seq();
        let cancel = crate::flows::Cancel::default();
        let job = worker::CtJob::Transport {
            seq,
            listen_port,
            endpoints: n.endpoints.clone(),
            router: self.system.addresses.values().map(|a| a.address).collect(),
            cancel: cancel.clone(),
        };
        match self.lanes.conntrack(job) {
            Ok(()) => self.transport_flight = Some((seq, n, self.applied_generation, cancel)),
            Err(Lost::Full) => {}
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn transport_read(&mut self, seq: u64, result: std::result::Result<Vec<(bool, u32)>, String>) {
        let Some((_, key, generation, cancel)) = self.transport_flight.take_if(|(s, ..)| *s == seq) else {
            return;
        };
        let mask = self.cfg.routing.fwmark_mask;
        let now = Instant::now();
        match result {
            Ok(entries) => {
                let line = crate::flows::transport_line(
                    &entries,
                    mask.mask(),
                    self.cfg
                        .uplinks
                        .iter()
                        .map(|u| (u.name.as_str(), mask.encode(FieldValue::path(u.id)))),
                )
                .map(str::to_owned);
                self.transport_lines.insert(
                    key.interface.clone(),
                    TransportLine {
                        key,
                        line,
                        generation,
                        at: now,
                        retry: now,
                    },
                );
            }
            // A lookup cancelled for a clear or a reset is done again at the
            // next pass (PK10-F11).
            Err(_) if cancel.cancelled() => {}
            // What was named stands, with its own time of renewal, until a
            // lookup succeeds (PK10-F11); a failure is tried again after
            // LINE_REFRESH, never at once (PK10-R28).
            Err(e) => {
                debug!(overlay = %key.interface, "the transport's entries were not read: {e}");
                let retry = now + LINE_REFRESH;
                match self.transport_lines.get_mut(&key.interface) {
                    Some(c) if c.key == key => c.retry = retry,
                    _ => {
                        self.transport_lines.insert(
                            key.interface.clone(),
                            TransportLine {
                                key,
                                line: None,
                                generation,
                                at: now,
                                retry,
                            },
                        );
                    }
                }
            }
        }
        self.refresh_connect();
    }

    /// Reads the WireGuard configuration files again (startup, reloads,
    /// full reconciliations).
    fn read_endpoints(&mut self) {
        let interfaces = crate::endpoints::read_for(&self.cfg);
        if interfaces.is_empty() {
            self.endpoint_names.clear();
            self.overlay_allowed.clear();
            self.endpoints_flight = None;
            self.refresh_endpoints();
            return;
        }
        let seq = self.next_seq();
        self.endpoints_flight = Some(seq);
        self.lanes.endpoints(seq, interfaces);
    }

    /// A read made before a pass that must use it (startup, a reload's
    /// commit): it replaces any read in flight.
    fn endpoints_now(&mut self, read: crate::endpoints::Read) {
        let seq = self.next_seq();
        self.endpoints_flight = Some(seq);
        self.endpoints_read(seq, read);
    }

    fn endpoints_read(&mut self, seq: u64, read: crate::endpoints::Read) {
        if self.endpoints_flight.take_if(|s| *s == seq).is_none() {
            return;
        }
        for (p, e) in &read.unreadable {
            debug!("{}: not read for WireGuard endpoints: {e}", p.display());
        }
        let concerned = crate::endpoints::concerned(&self.cfg);
        self.endpoint_names = read
            .named
            .into_iter()
            .filter(|n| concerned.contains(&n.overlay))
            .collect();
        if read.allowed != self.overlay_allowed {
            self.overlay_allowed = read.allowed;
            self.dirty = true;
        }
        self.refresh_endpoints();
    }

    /// `wireguard_endpoint_name`'s status hint (FR-KS-9): a server given by
    /// name in the files, or, without one, the router's DNS rejected while
    /// the overlay waits.
    fn refresh_endpoints(&mut self) {
        let since = events::now_rfc3339();
        let mut findings = Vec::new();
        let concerned = crate::endpoints::concerned(&self.cfg);
        for o in &concerned {
            let texts = match self.endpoint_names.iter().find(|n| &n.overlay == o) {
                Some(n) => Some(crate::endpoints::texts(n)),
                None => {
                    let waiting = self.overlays.waiting(&self.cfg, o).is_some()
                        && self
                            .overlays
                            .current
                            .iter()
                            .any(|c| &c.interface == o && c.ifindex.is_some());
                    (waiting && self.ks.dns_rejected()).then(|| crate::endpoints::dns_texts(o))
                }
            };
            if let Some((summary, detail)) = texts {
                findings.extend(logged(Finding::new(
                    Code::WireguardEndpointName,
                    Severity::Warning,
                    Object::new(ObjectKind::Overlay, o),
                    summary,
                    detail,
                    since.clone(),
                )));
            }
        }
        if replace_findings(&mut self.endpoint_findings, findings) {
            self.status_dirty = true;
        }
    }

    /// tailscaled is asked while the kill switch is on and an overlay is
    /// Tailscale's (design note 9 D15).
    fn tailscale_wanted(&self) -> bool {
        self.cfg.routing.overlay_kill_switch && self.overlays.tailscale().is_some()
    }

    fn dispatch_tailscale(&mut self) {
        if !self.tailscale_wanted() {
            if self.tailscale.state.is_some() {
                self.tailscale = crate::tailscale::Watch::default();
                self.refresh_tailscale();
            }
            return;
        }
        if self.tailscale_flight.is_some() || Instant::now() < self.next_tailscale {
            return;
        }
        let seq = self.next_seq();
        self.tailscale_flight = Some(seq);
        self.next_tailscale = Instant::now() + crate::tailscale::EVERY;
        self.lanes.tailscale(seq);
    }

    fn tailscale_read(&mut self, seq: u64, result: std::result::Result<crate::tailscale::State, String>) {
        if self.tailscale_flight.take_if(|s| *s == seq).is_none() {
            return;
        }
        if let Err(e) = &result {
            debug!("tailscaled's local interface: {e}");
        }
        let before = self.tailscale.state.clone();
        self.tailscale.read(std::time::SystemTime::now(), result.ok());
        if self.tailscale.state != before {
            self.dirty = true;
        }
        self.refresh_tailscale();
    }

    /// `tailscale_not_connected` (FR-KS-9): tailscaled not running for more
    /// than a minute under the kill switch, with the record's evidence.
    fn refresh_tailscale(&mut self) {
        let now = std::time::SystemTime::now();
        let mut findings = Vec::new();
        if let (Some(d), Some(state)) = (self.tailscale.not_connected(now), &self.tailscale.state)
            && let Some(o) = self.overlays.tailscale()
        {
            let (rejected, interfaces, before) = self
                .ks
                .overlay_rejections(&o.interface, self.overlays.derived_since(&o.interface));
            let uplinks = interfaces
                .iter()
                .map(|i| {
                    self.identification
                        .uplink_named(i)
                        .and_then(|id| self.cfg.uplink(id))
                        .map_or_else(|| i.clone(), |u| u.name.clone())
                })
                .collect();
            let e = crate::tailscale::Evidence {
                rejected,
                uplinks,
                before_derivation: before,
            };
            let (summary, detail) = crate::tailscale::texts(&o.interface, state, d, &e);
            // Its age and its rejected count are not material (FR-EV-1).
            let key = crate::tailscale::substance(&o.interface, state, &e);
            findings.extend(
                logged(Finding::new(
                    Code::TailscaleNotConnected,
                    Severity::Warning,
                    Object::new(ObjectKind::Overlay, &o.interface),
                    summary,
                    detail,
                    events::rfc3339(now),
                ))
                .map(|f| f.with_substance(key)),
            );
        }
        if replace_findings(&mut self.tailscale_findings, findings) {
            self.status_dirty = true;
        }
    }

    /// FR-API-6's `kill_switch` section.
    fn kill_switch_status(&self) -> status::KillSwitchStatus {
        if !self.cfg.routing.overlay_kill_switch {
            return status::KillSwitchStatus {
                state: "off",
                ..status::KillSwitchStatus::default()
            };
        }
        // The record's part as the last reading left it; the windows'
        // remaining time and tailscaled's state as of now.
        let mut st = status::KillSwitchStatus {
            state: "on",
            ..self.ks_status.clone()
        };
        st.bootstrap = self.windows.status(&self.cfg, now_ms());
        st.portal_login = self
            .portal
            .window()
            .filter(|w| self.portal_authorised(w.id) == Some(true))
            .map(|w| status::KillSwitchPortal {
                uplink: w.uplink.clone(),
                until: crate::portal::wall(w.end_ms, now_ms()),
            });
        if let (Some(f), Some(state)) = (self.tailscale_findings.first(), &self.tailscale.state) {
            let overlay = f.object().name.as_str().to_owned();
            st.tailscale = Some(status::TailscaleStatus {
                rejected: self.ks.overlay_rejections(&overlay, None).0,
                overlay,
                state: status::text(&state.backend),
                health: state.health.iter().map(|h| status::text(h)).collect(),
            });
        }
        st
    }

    /// Identifies the configuration's devices in the view again (FR-DISC-1);
    /// the previous identification when it changed.
    fn identify(&mut self) -> Option<crate::identify::Identification> {
        let new = crate::identify::identify_in(&self.cfg, &self.system, &self.manifest.last_names);
        if new == self.identification {
            return None;
        }
        let old = std::mem::replace(&mut self.identification, new);
        self.identification_changed(&old);
        Some(old)
    }

    /// What follows a change of the identification: the barrier of newly
    /// matched devices, the settings and names of renamed ones, the names
    /// recorded, the findings and their events.
    fn identification_changed(&mut self, old: &crate::identify::Identification) {
        use crate::identify::Block;
        self.dirty = true;
        self.status_dirty = true;
        let managed = self.cfg.firewall.mode == FirewallMode::Managed;
        let mut renames = Vec::new();
        let mut fresh = Vec::new();
        for u in &self.cfg.uplinks {
            let block = Block::Uplink(u.id);
            let keys: Vec<PathKey> = u.families().map(|family| PathKey { uplink: u.id, family }).collect();
            match (old.device(block), self.identification.device(block)) {
                (Some(w), Some(n)) if w.index == n.index => {
                    if w.name != n.name {
                        info!(uplink = %u.name, from = %w.name, to = %n.name, "the uplink's device was renamed");
                        renames.push((w.name.clone(), n.name.clone()));
                    }
                }
                (_, Some(n)) => {
                    info!(uplink = %u.name, device = %n.name, "the uplink matches a device");
                    // A new incarnation has no last gateway (FR-DISC-3).
                    for k in &keys {
                        if let Some(g) = self.gateways.get_mut(k) {
                            g.new_incarnation();
                        }
                    }
                    if managed {
                        self.identity_pending.extend(keys);
                    }
                    // A new incarnation, or a first match, gets its settings
                    // at once, not after the old one's backoff; a job in
                    // flight wrote to another device: its completion no
                    // longer counts (Codex PK12A-C2, Fable PK12A-F1).
                    fresh.push(n.name.clone());
                    // The managers' evidence is by device name: none for
                    // this incarnation until a read started after it
                    // (Codex PK12C-C6, C12).
                    if let Some(r) = &self.managers_reader {
                        self.managers_stale.insert(n.name.clone(), r.ask_fresh());
                    }
                }
                (w, None) => {
                    if let Some(w) = w {
                        info!(uplink = %u.name, device = %w.name, "the uplink no longer matches its device");
                    }
                    for k in keys {
                        self.identity_pending.remove(&k);
                        if let Some(g) = self.gateways.get_mut(&k) {
                            g.new_incarnation();
                        }
                    }
                }
            }
        }
        self.identity_seen.extend(matched_identities(&self.identification));
        self.rename_sysctls(&renames);
        for name in fresh {
            let scope = SysctlScope::Interface(name.clone());
            self.sysctls_applied.remove(&scope);
            self.sysctls_flight.remove(&scope);
            self.sysctls_pending.insert(scope);
            self.sysctl_retries.remove(&name);
            self.sysctls_failed.remove(&name);
        }
        // The last names, write-ahead before the settings of a renamed
        // device are written under its new name (PK12-D20).
        let last_names: BTreeMap<String, String> = self
            .identification
            .last_names()
            .filter(|(m, n)| self.last_name(m) != Some(*n))
            .map(|(m, n)| (m, n.to_owned()))
            .collect();
        self.names_owed.merge(Names {
            last_names,
            renames: if renames.is_empty() { Vec::new() } else { vec![renames] },
        });
        self.dispatch_names();
        self.refresh_identity_findings();
    }

    /// The identification's findings, which also depend on the
    /// configuration: the kill switch makes an unguarded conflict degraded
    /// (FR-KS-1), downlinks and refused names leave a device unguarded.
    fn refresh_identity_findings(&mut self) {
        let since = events::now_rfc3339();
        let found = checks::identification(&self.cfg, &self.identification).status_findings(&since);
        self.status_dirty |= replace_findings(&mut self.identity_findings, found);
    }

    /// Devices renamed under the same incarnation keep their settings
    /// (FR-DISC-1): what was applied under an old name counts under the new
    /// one, checked again there; a job in flight under the old name no
    /// longer counts (PK12-D20). One identification change's renames move
    /// together, so that a swap of two names keeps both (Fable PK12A-F5).
    fn rename_sysctls(&mut self, renames: &[(String, String)]) {
        let mut moved = Vec::new();
        for (from, to) in renames {
            let old = SysctlScope::Interface(from.clone());
            let applied = self.sysctls_applied.remove(&old);
            self.sysctls_flight.remove(&old);
            self.sysctls_pending.remove(&old);
            moved.push((
                from,
                to,
                applied,
                self.sysctl_retries.remove(from),
                self.sysctls_failed.remove(from),
            ));
        }
        for (from, to, applied, retry, failed) in moved {
            let new = SysctlScope::Interface(to.clone());
            if let Some((settings, manage)) = applied {
                let settings = settings.iter().map(|s| sysctl::renamed(s, from, to)).collect();
                self.sysctls_applied.insert(new.clone(), (settings, manage));
            }
            self.sysctls_flight.remove(&new);
            self.sysctls_pending.insert(new);
            if let Some(r) = retry {
                self.sysctl_retries.insert(to.clone(), r);
            }
            if let Some(e) = failed {
                self.sysctls_failed.insert(to.clone(), e);
            }
        }
    }

    /// Gives the names owed to the persist lane, one job at a time, after
    /// a failed write's backoff.
    fn dispatch_names(&mut self) {
        if self.names_flight.is_some()
            || self.names_owed.is_empty()
            || self.names_retry.as_ref().is_some_and(|r| Instant::now() < r.at)
        {
            return;
        }
        let names = std::mem::take(&mut self.names_owed);
        let seq = self.next_seq();
        let job = PersistJob::Names {
            seq,
            last_names: names.last_names.clone(),
            renames: names.renames.clone(),
        };
        match self.lanes.persist(job) {
            Ok(()) => self.names_flight = Some((seq, names)),
            Err(Lost::Full) => {
                self.names_owed = names;
                self.dirty = true;
            }
            Err(Lost::Closed) => {
                self.names_owed = names;
                self.lost();
            }
        }
    }

    /// The names' write completed: on failure, owed again, before what
    /// came meanwhile, after a backoff.
    fn names_written(&mut self, seq: u64, result: std::result::Result<(), String>) {
        let Some((_, names)) = self.names_flight.take_if(|(s, _)| *s == seq) else {
            return;
        };
        self.dirty = true;
        match result {
            Ok(()) => self.names_retry = None,
            Err(e) => {
                warn!("the devices' names are not recorded yet, retrying: {e}");
                let later = std::mem::replace(&mut self.names_owed, names);
                self.names_owed.merge(later);
                self.names_retry = Some(Retry::after(self.names_retry.as_ref()));
            }
        }
    }

    fn set_manifest(&mut self, manifest: Manifest) {
        // The bindings follow the manifest and the configuration (a reload
        // refreshes them itself).
        if manifest != self.manifest {
            self.manifest = manifest;
            self.refresh_bindings();
        }
    }

    fn refresh_bindings(&mut self) {
        self.bindings = (
            status::Bindings::of(&self.manifest, &self.cfg),
            status::Bindings::findings(&self.manifest),
        );
        self.status_dirty = true;
    }

    /// The totals, held briefly: a scrape only reads them.
    fn totals(&self) -> std::sync::MutexGuard<'_, crate::metrics::Totals> {
        self.totals.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A lane is gone (FR-REC-7).
    fn lost(&mut self) {
        self.fatal = Some("an internal I/O lane stopped".into());
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// Discovery, readiness, probers and active sets; returns the planner
    /// input.
    fn evaluate(&mut self) -> Input {
        let (discovered, edges) = self.discover();
        let found = checks::gateway_findings(&self.cfg, &self.identification, &self.system, &discovered);
        // The time is written only when a finding needs it.
        let found = match found.items.is_empty() {
            true => Vec::new(),
            false => found.status_findings(&events::now_rfc3339()),
        };
        self.status_dirty |= replace_findings(&mut self.gateway_findings, found);
        let mut input = Input::default();
        // The assignments the applied table holds: a path whose uplink
        // newly matched a device waits for the table that names it
        // (Fable PK12-F6).
        // Only those a transaction in flight keeps count, and none while the
        // table is missing (Codex PK12A-C6), as for the routing barrier.
        let applied: BTreeSet<Assignment> = match (&self.nft_applied, &self.nft_flight) {
            _ if self.nft_missing => BTreeSet::new(),
            (Some((_, a)), Some(f)) => a.intersection(&f.configured).cloned().collect(),
            (Some((_, a)), None) => a.clone(),
            (None, _) => BTreeSet::new(),
        };
        // The table whose flowtable the kernel may hold, for the identity
        // barrier.
        let held = self
            .nft_applied
            .as_ref()
            .filter(|_| self.offload.may_hold)
            .map(|(t, _)| Arc::clone(t));
        let mut restored = Vec::new();
        for (key, raw) in discovered {
            let previous = self.paths.get(&key).and_then(|p| p.discovered.as_ref());
            // A refreshed or re-read expiry of the default route is no change
            // (FR-DISC-7): with Router Advertisements every few seconds, each
            // one logged a change and retried a failed installation.
            let unchanged = previous.is_some_and(|p| p.same_values(&raw));
            if !unchanged {
                // FR-DISC-7: installation is retried at each discovery change.
                self.route_failed.remove(&key);
            }
            // The readiness the overrides below set; the discovery's own
            // stays in `raw`.
            let mut readiness = raw.ready;
            if let Some((e, _)) = self.route_failed.get(&key)
                && readiness.is_ok()
            {
                debug!("path {key:?} not ready: route installation failed ({e})");
                readiness = Err(Reason::RouteInstallFailed);
            }
            let interface = self.identification.uplink(key.uplink).map(str::to_owned);
            if self.identity_pending.contains(&key) {
                let named = interface.as_ref().is_some_and(|n| applied.contains(&(key, n.clone())));
                // A device that took a name the table held: the offload
                // objects re-created for it (FR-DISC-1, AS-82; design note
                // 12, "The takeover barrier").
                let hooked = named
                    && self
                        .identification
                        .device(crate::identify::Block::Uplink(key.uplink))
                        .is_some_and(|dev| {
                            hooked_elsewhere(
                                held.as_ref().and_then(|t| t.flowtable.as_ref()),
                                dev,
                                &self.system.links,
                            )
                        });
                if named && !hooked {
                    self.identity_pending.remove(&key);
                } else if readiness.is_ok() {
                    match named {
                        true => debug!(
                            "path {key:?} not ready: the offload objects still hook the device that had its name"
                        ),
                        false => debug!("path {key:?} not ready: its device waits for the table that names it"),
                    }
                    readiness = Err(Reason::RouteInstallFailed);
                }
            }
            // The interface's settings are part of the path's installation:
            // a path is not ready until those of its family are applied, nor
            // while they fail.
            if let Some(i) = &interface
                && self.sysctls_unapplied(&SysctlScope::Interface(i.clone()), Some(key.family))
                && readiness.is_ok()
            {
                debug!(
                    "path {key:?} not ready: sysctls of {i} pending ({})",
                    self.sysctls_failed.get(i).map_or("not applied yet", String::as_str)
                );
                readiness = Err(Reason::RouteInstallFailed);
            }
            // A path a reload adds while unavailable may carry labelled
            // flows (its uplink's id retained from before, whatever recovery
            // did meanwhile): its cause holds from the start, as at startup
            // (PK10-R15, R19); the discovery's own reason, not the
            // overrides above, which hold for a moment on every new path
            // (PK10-F10).
            let first = raw.ready.as_ref().err().copied().unwrap_or(Reason::Startup);
            let held = self.paths.get(&key).and_then(|p| p.hold.clone());
            let unconfirmed =
                held.is_some_and(|h| !h.continues(&raw) && h.waits_for_route(&raw)) && self.defer_expiry(key);
            let p = self
                .paths
                .entry(key)
                .or_insert_with(|| PathRuntime::new(None, Machine::new(false, first, None)));
            if key.family == Family::V6 && raw.gateway_missing {
                let (since, warned) = p.gateway_wait.get_or_insert((Instant::now(), false));
                let delay = gateway_warning();
                if !*warned && since.elapsed() >= delay {
                    *warned = true;
                    let delay = if delay.subsec_millis() == 0 {
                        format!("{} s", delay.as_secs())
                    } else {
                        format!("{} ms", delay.as_millis())
                    };
                    // The causes come from the interface's settings, read
                    // outside the State task (IMPL-4).
                    let job = PersistJob::GatewayWarning {
                        path: key,
                        interface: interface.clone().unwrap_or_default(),
                        delay,
                    };
                    if self.lanes.persist(job) == Err(Lost::Closed) {
                        self.fatal = Some("an internal I/O lane stopped".into());
                    }
                }
            } else {
                p.gateway_wait = None;
            }
            if !unchanged {
                info!(uplink = key.uplink.get(), family = %key.family, ready = ?raw.ready.as_ref().map(|r| (r.source, r.gateway, r.ifindex)), "path discovery changed");
                // FR-EV-1, E8: address and gateway changes of the observed
                // values, the source and gateway of a ready path kept while
                // it is not ready; nothing at the first observation.
                if let Some(u) = self.cfg.uplink(key.uplink) {
                    let was = p.observed.clone();
                    if let Ok(r) = &raw.ready {
                        p.observed.source = Some(r.source);
                        p.observed.gateway = Some(r.gateway);
                    }
                    p.observed.locals = Some(raw.local_addresses.clone());
                    let now = &p.observed;
                    if let (Some(old_locals), Some(new_locals)) = (&was.locals, &now.locals)
                        && (was.source.is_some() && was.source != now.source || old_locals != new_locals)
                    {
                        self.pending_events.push(address_event(
                            &u.name,
                            key.family,
                            (was.source, old_locals),
                            (now.source, new_locals),
                        ));
                    }
                    if let (Some(old), Some(new)) = (was.gateway, now.gateway)
                        && old != new
                        && !edges.contains_key(&key)
                    {
                        self.pending_events.push(gateway_event(&u.name, key.family, old, new));
                    }
                }
            }
            if let (Some(e), Some(u)) = (edges.get(&key), self.cfg.uplink(key.uplink)) {
                info!(uplink = %u.name, family = %key.family, edge = ?e, "gateway retention");
                self.pending_events.push(retention_event(&u.name, key.family, e));
                self.status_dirty = true;
            }
            let reason = readiness.as_ref().err().copied().unwrap_or(Reason::Startup);
            // FR-HEALTH-3's roaming hold (started by the continuity check
            // at the loss): decided before the readiness change; a failure
            // that is only an unconfirmed expiry waits for its re-read.
            let boottime_ms = now_ms();
            let decision = p
                .hold
                .as_ref()
                .map(|h| match h.decide(&raw, readiness.as_ref().ok(), boottime_ms) {
                    crate::hold::Decision::Ended if !h.expired(boottime_ms) && unconfirmed => {
                        crate::hold::Decision::Held
                    }
                    other => other,
                });
            let transition = match decision {
                Some(crate::hold::Decision::Restored) => {
                    p.hold = None;
                    p.hold_returned = true;
                    info!(uplink = key.uplink.get(), family = %key.family, "carrier restored within the roaming hold: up, an immediate round decides");
                    restored.push(key);
                    p.machine.restore()
                }
                Some(crate::hold::Decision::Ended) => {
                    info!(uplink = key.uplink.get(), family = %key.family, "roaming hold ended");
                    p.hold = None;
                    p.machine.set_ready(readiness.is_ok(), reason)
                }
                // Held: the path is not ready, and stays so.
                Some(crate::hold::Decision::Held) | None => p.machine.set_ready(readiness.is_ok(), reason),
            };
            let _ = p.note_cause();
            // FR-DISC-5: the link state, reported with the health
            // transition it comes with or by `path_link_changed`.
            let ready = p.machine.is_ready();
            let link = LinkState {
                ready,
                reason: (!ready).then(|| p.machine.reason().readiness()).flatten(),
                carrier: raw.ifindex.and_then(|i| self.system.links.get(&i)).map(|l| l.lower_up),
                ifindex: raw.ifindex,
            };
            let failure = (link.reason == Some(crate::doc::ReadinessReason::RouteInstallFailed))
                .then(|| self.route_failed.get(&key).map(|(_, f)| f.clone()))
                .flatten();
            let old_link = p.link.replace(link.clone());
            let local_addresses = raw.local_addresses.clone();
            p.discovered = Some(raw);
            input.paths.insert(
                key,
                PathInput {
                    ready: readiness.ok(),
                    local_addresses,
                    healthy: p.machine.is_up(),
                    drained: self.drained.contains(&key.uplink),
                },
            );
            match (transition, old_link) {
                (Some(t), old) => {
                    let link = LinkChange {
                        old: old.unwrap_or_else(|| link.clone()),
                        new: link,
                    };
                    self.transitioned(key, t, Some((link, failure)));
                }
                (None, Some(old)) if old != link => {
                    if let Some(u) = self.cfg.uplink(key.uplink) {
                        self.pending_events
                            .push(link_event(&u.name, key.family, old, link, failure));
                    }
                }
                _ => {}
            }
        }
        self.prune_paths(|k| input.paths.contains_key(k));
        self.manage_probers();
        // The roaming hold's deciding round (FR-HEALTH-3): immediate.
        // FR-SYS-3: a gateway discovered, or the path gone, ends its
        // warning.
        let waiting: Vec<Object> = self
            .paths
            .iter()
            .filter(|(_, p)| p.gateway_wait.is_some_and(|(_, warned)| warned))
            .filter_map(|(k, _)| Some(Object::path(&self.cfg.uplink(k.uplink)?.name, k.family)))
            .collect();
        let kept: Vec<Finding> = self
            .conditions
            .iter()
            .filter(|f| f.code() == Code::Ipv6GatewayMissing && waiting.contains(f.object()))
            .cloned()
            .collect();
        // Unchanged findings leave the slot as it is (`replace_findings`).
        self.conditions_of(Code::Ipv6GatewayMissing, kept, None);
        for key in restored {
            if let Some((_, schedule)) = self.paths.get_mut(&key).and_then(|p| p.prober.as_mut()) {
                schedule.immediate();
            }
        }
        for family in Family::ALL {
            if !self.cfg.manages(family) {
                continue;
            }
            let candidates = select::default_candidates(&self.cfg, &input.paths, family);
            let previous = self.active.get(&family).cloned().unwrap_or_default();
            let set = select::active_set(&candidates, self.cfg.routing.all_down_policy, &previous);
            if set != previous {
                let (old, new) = (self.cfg.uplink_names(&previous), self.cfg.uplink_names(&set));
                let message = format!("{family} active set: [{}] -> [{}]", old.join(", "), new.join(", "));
                self.pending_events
                    .push(NewEvent::new(EventBody::ActiveSetChanged { old, new }, message).family(family));
                self.active.insert(family, set.clone());
                self.write_checkpoint();
            }
            input.active.insert(family, set);
            for (number, selected) in select::selections(&self.cfg, &input.paths, family) {
                let previous = self.selected.get(&(number, family));
                if previous != Some(&selected) {
                    self.selection_changed(number, family, previous.cloned(), &selected);
                    self.status_dirty = true;
                }
                input.selected.insert((number, family), selected.members.clone());
                self.selected.insert((number, family), selected);
            }
        }
        // Selections and families a reload removed.
        self.selected
            .retain(|(n, f), _| self.cfg.manages(*f) && self.cfg.selection(*n).is_some());
        // The roles after the selections (PK12-D7); a resume's rounds once
        // discovery has run on the resynchronised view.
        self.reschedule();
        self.finish_resume();
        input.interfaces = Input::current_interfaces(&self.cfg, &self.identification);
        // FR-PORTAL-1: the window's uplink, routed by T + 96 per family
        // while its path is ready.
        input.portal = self.portal.uplink();
        input.vpn_default = self.observe_vpn_default();
        self.observe_detections();
        self.refresh_managers();
        self.dispatch_sockets();
        self.dispatch_exceptions();
        input
    }

    /// The VPN default of the pass (FR-ROUTE-9): its events, and the copies
    /// for table T + 97.
    fn observe_vpn_default(&mut self) -> BTreeMap<Family, Vec<(Option<ipnet::IpNet>, plan::NextHop)>> {
        let events = self
            .vpn
            .observe(&self.cfg, &self.identification, &self.system, std::time::Instant::now());
        if !events.is_empty() {
            // FR-ROUTE-10: the sockets that skip it are read again.
            self.sockets_due = true;
            self.status_dirty = true;
        }
        // Logged when emitted (E9).
        self.pending_events.extend(events);
        self.vpn.copies()
    }

    /// FR-ROUTE-9's and FR-ROUTE-10's findings over the view (design note 9
    /// D8): every pass follows a notification or a full reconciliation.
    /// Degraded ones are degradation reasons by their codes.
    fn observe_detections(&mut self) {
        let mut found: Vec<detect::Detection> = Vec::new();
        for d in checks::routing_of(&self.system, &self.cfg, true).items {
            // One finding per object (two foreign rules of one family and
            // priority).
            if found.iter().any(|f| f.code == d.code && f.object == d.object) {
                continue;
            }
            found.push(d.into());
        }
        found.extend(detect::routes::observed(
            &self.cfg,
            &self.identification,
            &self.system,
            &self.overlays.devices,
            &self.overlays.current,
            std::time::Instant::now(),
        ));
        found.extend(self.vpn.detections().cloned());
        found.extend(self.offload_routing());
        found.extend(self.discovery_detections());
        if refresh(&mut self.route_findings, &found) {
            self.status_dirty = true;
        }
    }

    /// Discovery's detections over the view, at every pass (design note 12
    /// D9): FR-DISC-8, FR-PROBE-2 (the target still probed), FR-DISC-10
    /// with the IPv4 paths usable now, FR-ROUTE-11.
    fn discovery_detections(&self) -> Vec<detect::Detection> {
        use crate::detect::discovery as d;
        let (cfg, id, system) = (&self.cfg, &self.identification, &self.system);
        let mut found: Vec<detect::Detection> = d::missing_prefixes(system, cfg, id, &mut Vec::new())
            .iter()
            .map(d::MissingPrefixes::detection)
            .collect();
        found.extend(d::local_target_detections(&d::local_targets(
            &checks::local_addresses(system),
            cfg,
            id,
        )));
        found.extend(d::translation_detections(cfg, id, system, |u| {
            self.paths
                .get(&PathKey {
                    uplink: u,
                    family: Family::V4,
                })
                .is_some_and(|p| p.machine.is_ready() && p.machine.is_up())
        }));
        found.extend(d::family_detections(cfg, id, system));
        found.extend(self.ping_unanswered());
        found
    }

    /// FR-PROBE-6's `ping_unanswered`: a ready path `down` whose last
    /// diagnostic batch succeeded. NetworkManager's portal state joins in
    /// package 12c (unknown counts as no portal); the login remedy first
    /// while the kill switch is on and `overlay_not_connecting` names the
    /// line.
    fn ping_unanswered(&self) -> Vec<detect::Detection> {
        self.paths
            .iter()
            .filter(|(_, p)| p.batch.succeeded() && p.ready_down())
            // While NetworkManager reports a portal for the device, the
            // portal explains it (FR-PORTAL-3); unknown counts as none.
            .filter(|(key, _)| !self.nm_device(key.uplink).is_some_and(crate::managers::Device::portal))
            .filter_map(|(key, _)| {
                let u = self.cfg.uplink(key.uplink)?;
                let targets: Vec<std::net::IpAddr> = u
                    .health
                    .targets(key.family)
                    .iter()
                    .filter_map(crate::config::Target::icmp)
                    .collect();
                let login_first = self.cfg.routing.overlay_kill_switch
                    && self
                        .transport_lines
                        .values()
                        .any(|c| c.line.as_deref() == Some(u.name.as_str()));
                Some(detect::discovery::ping_unanswered(
                    &u.name,
                    key.family,
                    &targets,
                    login_first,
                ))
            })
            .collect()
    }

    /// FR-OFL-7's routing causes over the view, at every pass: the
    /// findings, and the reasons `offload_foreign_routing` (suspends with
    /// `"auto"`) and `offload_fwmark_rule` (warns).
    fn offload_routing(&mut self) -> Vec<detect::Detection> {
        let offload = self.offload.plan.as_ref().is_some_and(|p| p.inactive.is_none());
        let field = self.cfg.routing.fwmark_mask.mask();
        let marks: Vec<(u32, u32)> = self
            .overlays
            .own_marks(field)
            .into_iter()
            .map(|(_, v, m)| (v, m))
            .collect();
        let found: Vec<detect::Detection> = checks::offload_routing(
            &self.system,
            self.cfg.routing.route_protocol,
            &marks,
            self.cfg.routing.flow_offload,
            offload,
        )
        .items
        .into_iter()
        .map(detect::Detection::from)
        .collect();
        for code in [Code::OffloadForeignRouting, Code::OffloadFwmarkRule] {
            self.offload_reason(code, found.iter().any(|d| d.code == code));
        }
        found
    }

    /// Reads the sockets carrying mark bits outside the field when owed
    /// (FR-ROUTE-10, design note 9 D9): while an overlay is declared or a
    /// VPN default is in use, at startup, at each full reconciliation and
    /// at each change of a derivation or of the VPN default; nothing
    /// otherwise.
    fn dispatch_sockets(&mut self) {
        if !self.sockets_wanted() {
            self.sockets_due = false;
            // No stale evidence for when the reads resume.
            self.marked.clear();
            self.udp_unreadable = false;
            if refresh(&mut self.socket_findings, &[]) {
                self.status_dirty = true;
            }
            return;
        }
        if !self.sockets_due || self.sockets_flight.is_some() {
            return;
        }
        let seq = self.next_seq();
        self.sockets_due = false;
        self.sockets_flight = Some(seq);
        self.lanes.sockets(
            seq,
            self.cfg.routing.fwmark_mask.mask(),
            self.nft_inputs.transports.clone(),
        );
    }

    /// FR-KS-6: deletes the cached IPv6 exceptions under default-like routes
    /// of undeclared interfaces when owed, once the kill switch's artifacts
    /// are installed: its stages in the applied table (managed mode) and
    /// every family's unmanaged-family tail, so that no exception created
    /// before them outlives the sweep (Codex D38-R1).
    fn dispatch_exceptions(&mut self) {
        let managed = self.cfg.manages(Family::V6);
        // Only under the kill switch (FR-ROUTE-4 (c), INV-7).
        if !self.cfg.routing.overlay_kill_switch {
            self.exceptions_due = false;
            return;
        }
        let protocol = self.protocol;
        let present = |r: &crate::plan::Rule| self.system.rules.iter().any(|o| o.is(r, protocol));
        // The artifacts no exception made before them may outlive: every
        // family's unmanaged-family tail and, with IPv6 managed, its rules
        // (FR-ROUTE-4: the final guard ends the use of the kernel's own
        // `main` rule).
        let tail = Family::ALL
            .into_iter()
            .filter(|f| self.cfg.has_tail(*f))
            .flat_map(Layout::tail_rules)
            .all(|r| present(&r))
            && (!managed || self.layout.static_rules(Family::V6).iter().all(present));
        // FR-ROUTE-4: under the kill switch, no IPv6 rule at B + 466 may
        // still look up the main table (a reload that enables it adds the
        // path table's rule before it deletes the old one).
        let bound: BTreeSet<(String, u32)> = self
            .system
            .rules
            .iter()
            .filter(|o| {
                o.family == Family::V6
                    && o.protocol == protocol
                    && self.layout.kind(o.priority) == Some(RuleKind::InterfaceLookup)
            })
            .filter_map(|o| match &o.shape {
                Some((s, plan::Action::Lookup(t))) => Some((s.oif.clone()?, *t)),
                _ => None,
            })
            .collect();
        let tail = tail && !(managed && bound.iter().any(|(_, t)| *t == crate::netlink::msg::TABLE_MAIN));
        if bound != self.exceptions_bound {
            self.exceptions_due = true;
            self.exceptions_bound = bound;
        }
        // A tail completed again (installed, repaired after another
        // program's deletion) or a change of the scope owes a sweep, for
        // the exceptions made meanwhile. An uplink identified by
        // `permanent_mac` and not identified yet counts as undeclared,
        // inside FR-FW-5's window.
        let scope = crate::exceptions::Scope::of(&self.cfg, &self.identification, &self.system);
        if (tail && !self.tail_complete) || scope != self.exceptions_scope {
            self.exceptions_due = true;
        }
        self.tail_complete = tail;
        self.exceptions_scope = scope.clone();
        if !self.exceptions_due || self.exceptions_flight.is_some() {
            return;
        }
        let stages = self.cfg.firewall.mode != FirewallMode::Managed
            || matches!(&self.nft_applied, Some((t, _)) if !self.nft_missing && t.chains.iter().any(|c| c.name == nft::KS_POST));
        if !stages || !tail {
            return;
        }
        let seq = self.next_seq();
        self.exceptions_due = false;
        self.exceptions_flight = Some(seq);
        self.lanes.exceptions(seq, scope);
    }

    /// The deletion's outcome (FR-KS-6); a failure is retried at the next
    /// full reconciliation.
    fn exceptions_swept(&mut self, seq: u64, result: std::result::Result<crate::exceptions::Swept, String>) {
        if self.exceptions_flight != Some(seq) {
            return;
        }
        self.exceptions_flight = None;
        match result {
            Ok(s) => {
                if !s.deleted.is_empty() {
                    info!(
                        "deleted the cached IPv6 routes to {} that bypassed PolyWAN's routing",
                        crate::exceptions::few(&s.deleted)
                    );
                }
                if !s.left.is_empty() {
                    debug!(
                        "cached IPv6 routes to {} still listed after their deletion",
                        crate::exceptions::few(&s.left)
                    );
                }
                for e in &s.failed {
                    warn!("{e}");
                }
            }
            Err(e) => warn!("{e}"),
        }
        self.dirty |= self.exceptions_due;
    }

    /// Whether the sockets are read: an overlay declared or a VPN default
    /// in use (FR-ROUTE-10).
    fn sockets_wanted(&self) -> bool {
        !self.cfg.overlays.is_empty() || self.vpn.in_use()
    }

    /// The sockets read (design note 9 D9); a read that ends after neither
    /// condition holds any longer publishes nothing (PK9-R12).
    fn sockets_read(&mut self, seq: u64, result: std::result::Result<crate::sockets::SocketsRead, String>) {
        if self.sockets_flight != Some(seq) {
            return;
        }
        self.sockets_flight = None;
        match result {
            Ok(_) if !self.sockets_wanted() => {}
            Ok(r) => {
                self.marked = crate::sockets::marked(self.cfg.routing.fwmark_mask.mask(), &r.sockets, &r.owners);
                self.udp_unreadable = r.udp_unreadable;
                let found = crate::sockets::detections(&self.cfg, &self.nft_inputs.transports, &r.sockets, &r.owners);
                if refresh(&mut self.socket_findings, &found) {
                    self.status_dirty = true;
                }
            }
            // Kept as shown; the next trigger reads again.
            Err(e) => debug!("reading the sockets failed: {e}"),
        }
        // A read owed meanwhile follows.
        self.dirty |= self.sockets_due;
    }

    /// What a selection's policies of `family` do while it is empty (§4.5).
    fn when_empty(&self, number: Number, family: Family) -> status::WhenEmpty {
        let mut w = status::WhenEmpty::default();
        let forwarded = self.cfg.policies.iter().map(|p| (p.selection, p.family, p.terminal));
        let local = self
            .cfg
            .local_policies
            .iter()
            .map(|p| (p.selection, p.family, p.terminal));
        for (_, _, terminal) in forwarded.chain(local).filter(|(s, f, _)| *s == number && *f == family) {
            *(if terminal { &mut w.block } else { &mut w.default }) = true;
        }
        w
    }

    fn selected_status(&self, number: Number, family: Family, s: &select::Selected) -> status::SelectedStatus {
        let when_empty = self.when_empty(number, family);
        status::SelectedStatus {
            tier: s.tier.map(|t| t as u32 + 1),
            members: self.cfg.uplink_names(&s.members),
            reason: s.reason,
            message: status::selection_message(s, when_empty),
            when_empty: if s.reason == SelectionReason::Empty {
                when_empty.words()
            } else {
                Vec::new()
            },
        }
    }

    /// `selection_changed` (FR-EV-1): the selected tier or members of a
    /// selection changed in a family; not at the first evaluation.
    fn selection_changed(
        &mut self,
        number: Number,
        family: Family,
        previous: Option<select::Selected>,
        new: &select::Selected,
    ) {
        let Some(old) = previous else { return };
        if old.tier == new.tier && old.members == new.members {
            return;
        }
        let Some(key) = self.cfg.selection(number).map(|s| s.key.to_string()) else {
            return;
        };
        let (o, n) = (
            self.selected_status(number, family, &old),
            self.selected_status(number, family, new),
        );
        let value = |s: &status::SelectedStatus| serde_json::json!({ "tier": s.tier, "members": s.members });
        let message = format!(
            "{family} selection {key}: [{}] -> [{}], {}",
            o.members.join(", "),
            n.members.join(", "),
            n.message
        );
        self.pending_events.push(
            NewEvent::new(
                EventBody::SelectionChanged {
                    old: Some(value(&o)),
                    new: Some(value(&n)),
                    reason: Some(new.reason),
                },
                message,
            )
            .object(Object {
                family: Some(family),
                ..Object::new(ObjectKind::Selection, &key)
            }),
        );
    }

    /// Starts, restarts or stops probers: a prober runs while its path is
    /// ready, installation included (FR-DISC-7); any change of interface,
    /// source or settings is a new generation (FR-PROBE-1, FR-PROBE-3).
    fn manage_probers(&mut self) {
        self.probers(false);
    }

    /// The waiting paths' probing started when due, at every pass, also
    /// one that waits for a batch or a confirming read (FR-PROBE-4): only
    /// starts, from the last evaluation.
    fn admit_probers(&mut self) {
        if self.paths.values().any(|p| p.probe_wait.is_some()) {
            self.probers(true);
        }
    }

    /// [`State::manage_probers`], or with `admit_only` only the start of
    /// waiting paths' probing.
    fn probers(&mut self, admit_only: bool) {
        let mask = self.cfg.routing.fwmark_mask;
        // FR-PROBE-4: a prober generation starts once its path's probe
        // route and rules are observed, so that no attempt is sent before
        // they can route it (AS-30 on a slow cold installation), and at the
        // latest PROBE_WAIT after its wait began, so that a path whose
        // probes cannot be routed (a failed or stalled installation) is
        // decided by its rounds rather than kept up without any.
        let now = Instant::now();
        let installed: BTreeSet<PathKey> = self
            .paths
            .iter()
            .filter(|(k, p)| {
                p.discovered
                    .as_ref()
                    .and_then(|d| Some((d.ready.as_ref().ok()?, &d.local_addresses)))
                    .is_some_and(|(r, locals)| self.probe_missing(**k, *r, locals).is_empty())
            })
            .map(|(k, _)| *k)
            .collect();
        for (key, p) in self.paths.iter_mut() {
            if admit_only && (p.prober.is_some() || p.probe_wait.is_none()) {
                continue;
            }
            // A reload may have removed the uplink, or this family of it,
            // since the evaluation.
            let Some(u) = self.cfg.uplink(key.uplink).filter(|u| u.path(key.family).is_some()) else {
                debug_assert!(admit_only, "a configured path");
                continue;
            };
            let interface = self.identification.uplink(key.uplink).map(str::to_owned);
            let ready = p
                .discovered
                .as_ref()
                .and_then(|d| d.ready.as_ref().ok())
                .filter(|_| p.machine.is_ready())
                .copied()
                .zip(interface);
            let wanted = ready.map(|(r, interface)| probe::Spec {
                path: *key,
                generation: 0,
                interface,
                ifindex: r.ifindex,
                source: r.source,
                mark: mask.encode(FieldValue::probe(key.uplink)),
                targets: u.health.targets(key.family).to_vec(),
                timeout: u.health.timeout,
                attempts: u.health.attempts,
                required_reachable: u.health.required_reachable,
                run_to_completion: u.health.quality.enabled(),
            });
            // The generation and the name are not the prober's identity:
            // a rename alone (FR-DISC-1) only changes the name its later
            // sockets bind (PK12-D19), with health, window and schedule
            // unchanged; the device is the same.
            let same = |w: &probe::Spec, c: &probe::Spec| {
                probe::Spec {
                    generation: c.generation,
                    interface: c.interface.clone(),
                    ..w.clone()
                } == *c
            };
            // A wait belongs to the generation it is for: another one waits
            // anew.
            if let (Some(w), Some((_, waited))) = (&wanted, &p.probe_wait)
                && !same(w, waited)
            {
                p.probe_wait = None;
            }
            let why = if installed.contains(key) {
                Some("its probe route and rules installed")
            } else if p
                .probe_wait
                .as_ref()
                .is_some_and(|(since, _)| now >= *since + PROBE_WAIT)
            {
                Some("its probe route and rules still missing after the wait")
            } else {
                None
            };
            let waiting = wanted.is_some() && why.is_none();
            if !waiting || p.prober.is_some() {
                p.probe_wait = None;
            }
            match (&wanted, &mut p.prober) {
                (None, None) => continue,
                // Nothing to retire, no generation to start yet.
                (Some(w), None) if waiting => {
                    if p.probe_wait.is_none() {
                        p.probe_wait = Some((now, w.clone()));
                    }
                    continue;
                }
                (Some(w), Some((prober, _))) if same(w, prober.spec()) => {
                    if w.interface != prober.spec().interface {
                        prober.rename(w.interface.clone());
                    }
                    continue;
                }
                _ => {}
            }
            // Dropping the prober aborts it, its batch with it.
            p.prober = None;
            p.fast = false;
            p.batch.generation();
            self.probe_generation += 1;
            p.generation = self.probe_generation;
            // FR-PROBE-5: a new probing generation, or a path no longer
            // ready, starts an empty window.
            p.window.clear();
            p.stats = quality::Stats::default();
            p.violating = false;
            if waiting {
                p.probe_wait = wanted.map(|w| (now, w));
                debug!(uplink = key.uplink.get(), family = %key.family, "probing waits for the path's probe route and rules");
            } else if let Some(mut spec) = wanted {
                let why = why.unwrap_or_default();
                debug!(uplink = key.uplink.get(), family = %key.family, generation = p.generation, "probing starts: {why}");
                spec.generation = p.generation;
                // FR-PROBE-6: a path probed while `down` has an episode.
                if !p.machine.is_up() {
                    p.batch.ensure_down(std::time::Instant::now());
                }
                // The role's cadence from the start: a path admitted between
                // two evaluations is in use or standby already.
                let schedule = Schedule::new(periods(u), Cadence::of(false, p.role.unwrap_or(Role::Standby), false));
                let mut prober = probe::spawn(spec, self.probe_tx.clone());
                prober.join(&self.probers);
                p.prober = Some((prober, schedule));
            }
        }
    }

    /// The steps that would install what a ready path's probing needs and
    /// is not observed as planned (FR-PROBE-4): its default route in its
    /// table, its probe rule and, for IPv4, the source rule of its address,
    /// without which loose reverse-path filtering drops the probes'
    /// replies. Empty once they are all installed.
    fn probe_missing(&self, key: PathKey, ready: plan::ReadyPath, locals: &BTreeSet<std::net::IpAddr>) -> Vec<Op> {
        let mut missing = Vec::new();
        let route = plan::path_route(key.family, self.layout.path_table(key.uplink), ready);
        if !reconcile::route_present(&self.system, self.protocol, &route) {
            missing.push(Op::ReplaceRoute(route));
        }
        let mut rules = vec![self.layout.path_rules(key.family, key.uplink)[0].clone()];
        if key.family == Family::V4 && locals.contains(&ready.source) {
            rules.push(self.layout.source_rules(key.family, key.uplink, ready.source)[0].clone());
        }
        for r in rules {
            if !self.system.rules.iter().any(|o| o.is(&r, self.protocol)) {
                missing.push(Op::AddRule(r));
            }
        }
        missing
    }

    /// The paths' roles and cadences (FR-PROBE-4), after the selections and
    /// after health or readiness transitions: an immediate round for a path
    /// whose role changes from standby to in use, the standby paths of a
    /// family at the normal cadence while a path in use of it is suspected.
    fn reschedule(&mut self) {
        let inputs: BTreeMap<PathKey, PathInput> = self
            .paths
            .iter()
            .map(|(k, p)| {
                let ready = p
                    .discovered
                    .as_ref()
                    .and_then(|d| d.ready.as_ref().ok())
                    .filter(|_| p.machine.is_ready())
                    .copied();
                let input = PathInput {
                    ready,
                    local_addresses: BTreeSet::new(),
                    healthy: p.machine.is_up(),
                    drained: self.drained.contains(&k.uplink),
                };
                (*k, input)
            })
            .collect();
        // FR-PORTAL-2: the window's uplink's ready paths are in use.
        let roles = select::roles(&self.cfg, &inputs, self.portal.uplink());
        let suspected: BTreeSet<Family> = roles
            .iter()
            .filter(|(k, r)| **r == Role::InUse && self.paths.get(k).is_some_and(|p| suspected(&p.machine)))
            .map(|(k, _)| k.family)
            .collect();
        for (key, p) in &mut self.paths {
            let role = roles.get(key).copied();
            let Some((_, schedule)) = &mut p.prober else {
                p.role = role;
                continue;
            };
            if p.role == Some(Role::Standby) && role == Some(Role::InUse) {
                debug!(uplink = key.uplink.get(), family = %key.family, "standby to in use: an immediate round");
                schedule.immediate();
            }
            p.role = role;
            if let Some(u) = self.cfg.uplink(key.uplink) {
                schedule.set_periods(periods(u));
            }
            let role = role.unwrap_or(Role::Standby);
            schedule.set_cadence(Cadence::of(p.fast, role, suspected.contains(&key.family)));
        }
    }

    /// One immediate round for every standby path of `family` (FR-PROBE-4:
    /// a path in use of it became suspected or went `down`).
    fn probe_standby(&mut self, family: Family) {
        for (key, p) in &mut self.paths {
            if key.family == family
                && p.role == Some(Role::Standby)
                && let Some((_, schedule)) = &mut p.prober
            {
                schedule.immediate();
            }
        }
    }

    /// Commands the rounds that are due (FR-PROBE-4), outside the pass:
    /// probe deadlines never wait for `step()`'s barriers (PK12-D7, D19).
    fn dispatch_rounds(&mut self) {
        // A suspend is looked for before every dispatch (PK12-D16).
        self.check_suspend();
        if self.resume.is_some() {
            return;
        }
        let now = Instant::now().into_std();
        // The offset checked with no resume seen: each round's start offset
        // is at most this (Fable PK12B-F2, Codex PK12B-C8).
        let offset = self.suspend_checked;
        for (key, p) in &mut self.paths {
            if self.resume_pending.contains(key) {
                continue;
            }
            // FR-PROBE-6's diagnostic batch, apart from the rounds.
            if p.batch_due().is_some_and(|d| d <= now)
                && let Some((prober, _)) = &mut p.prober
            {
                self.batches += 1;
                debug!(uplink = key.uplink.get(), family = %key.family, batch = self.batches, "diagnostic batch started");
                prober.batch(self.batches, self.probe_tx.clone());
                p.batch.started(self.batches, now);
            }
            let Some((prober, schedule)) = &mut p.prober else {
                continue;
            };
            if schedule.due(now).is_none_or(|d| d > now) {
                continue;
            }
            let round = schedule.next_round();
            let start = probe::Command::Start { round, offset };
            match prober.command(start) {
                Ok(()) => {
                    let kind = schedule.started(now);
                    p.rounds[kind.index()] += 1;
                    self.status_dirty = true;
                }
                // The prober reads its commands at once; a full queue means
                // it is stuck, which its report or its end will show.
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!(uplink = key.uplink.get(), family = %key.family, "the prober's commands are full");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    debug!(uplink = key.uplink.get(), family = %key.family, "the prober is gone");
                }
            }
        }
    }

    /// When the next round of some path is due: a deadline of the event
    /// loop, never a pass's (PK12-D19). A path whose prober takes no
    /// command waits for its report or its end instead.
    fn next_round(&self) -> Option<Instant> {
        if self.resume.is_some() {
            return None;
        }
        let now = Instant::now().into_std();
        // The rounds and the diagnostic batches due (FR-PROBE-6).
        self.paths
            .iter()
            .filter(|(k, _)| !self.resume_pending.contains(k))
            .flat_map(|(_, p)| {
                let round = p
                    .prober
                    .as_ref()
                    .filter(|(prober, _)| prober.takes_commands())
                    .and_then(|(_, s)| s.due(now));
                [round, p.batch_due()]
            })
            .flatten()
            .min()
            .map(Instant::from_std)
    }

    /// Compares the suspend offset with the last one accepted: an advance of
    /// 1 s or more is a resume (FR-PROBE-4).
    fn check_suspend(&mut self) {
        let now = Instant::now();
        let offset = crate::clock::suspend_offset_ms();
        self.suspend_checked = offset;
        if now >= self.next_suspend_check || crate::clock::resumed(self.suspend_epoch, offset) {
            self.next_suspend_check = now + SUSPEND_CHECK;
        }
        if crate::clock::resumed(self.suspend_epoch, offset) {
            info!(
                suspended_ms = offset - self.suspend_epoch,
                "resumed from a suspend: running rounds cancelled, the view resynchronised before the next rounds"
            );
            self.suspend_epoch = offset;
            self.start_resume();
        }
    }

    /// A resume (FR-PROBE-4, PK12-D9): the running rounds are cancelled,
    /// and a full resynchronisation sent from now on precedes one round for
    /// every ready path. Boottime deadlines are recomputed by the loop from
    /// the clock.
    fn start_resume(&mut self) {
        for (key, p) in &self.paths {
            if let Some((prober, schedule)) = &p.prober
                && let Some(round) = schedule.running()
                && prober.command(probe::Command::Cancel(round)).is_err()
            {
                debug!(uplink = key.uplink.get(), family = %key.family, "the prober took no cancellation");
            }
        }
        let before = self.resyncs_sent;
        self.request_resync();
        let needed = if self.resyncs_sent > before {
            self.resyncs_sent
        } else {
            before + 1
        };
        self.resume = Some(Resume {
            needed,
            dumped: false,
            failed: 0,
        });
        self.status_dirty = true;
    }

    /// The resume's resynchronisation is applied: an immediate round at once
    /// for every probed path that discovery on the new view finds ready on
    /// the same device and source as its prober, without waiting for the
    /// pass (Codex PK12B-C3); the others once `evaluate` ran, which may
    /// replace or stop their probers (no round from a stale readiness).
    fn release_resume(&mut self) {
        if !self.resume.is_some_and(|r| r.dumped) {
            return;
        }
        self.resume = None;
        let raw = self.discover_on_copies(|_| true);
        self.resume_pending.clear();
        for (key, p) in &mut self.paths {
            // A path still waiting for its probe route and rules (FR-PROBE-4)
            // is held like a prober's path until the next evaluation when
            // the dump no longer shows what it waits with.
            if let (None, Some((_, spec))) = (&p.prober, &p.probe_wait) {
                let same = raw
                    .get(key)
                    .and_then(|d| d.ready.as_ref().ok())
                    .is_some_and(|r| (r.ifindex, r.source) == (spec.ifindex, spec.source));
                if !same {
                    self.resume_pending.insert(*key);
                }
                continue;
            }
            let Some((prober, schedule)) = &mut p.prober else {
                continue;
            };
            let spec = prober.spec();
            let same = raw
                .get(key)
                .and_then(|d| d.ready.as_ref().ok())
                .is_some_and(|r| (r.ifindex, r.source) == (spec.ifindex, spec.source));
            schedule.immediate();
            if !same {
                self.resume_pending.insert(*key);
            }
        }
        info!(waiting = self.resume_pending.len(), "resume: ready paths probed");
    }

    /// Discovery on the current view with each path's retention applied to
    /// a copy of its memory: what the pass would find, a retained gateway
    /// included (Codex PK12B-C7), without changing the pass's own state.
    /// Retention is applied to the paths `wanted` selects (discovery itself
    /// stays global: FR-DISC-2 compares paths).
    fn discover_on_copies(&self, wanted: impl Fn(&PathKey) -> bool) -> BTreeMap<PathKey, Discovered> {
        let mut raw = discover::discover(
            &self.cfg,
            &self.identification,
            &self.system,
            self.protocol,
            &self.holders,
        );
        let now = std::time::Instant::now();
        let boottime_ms = now_ms();
        let [v4, v6] =
            Family::ALL.map(|f| crate::vpn::candidate(&self.cfg, &self.identification, &self.system, f, now));
        for (key, d) in raw.iter_mut().filter(|(k, _)| wanted(k)) {
            let learnt = discover::last_gateway(&self.system, key.family, d, boottime_ms);
            let cx = discover::retain::Context {
                system: &self.system,
                now,
                boottime_ms,
                vpn: if key.family == Family::V4 { v4 } else { v6 },
            };
            let _ = self
                .gateways
                .get(key)
                .cloned()
                .unwrap_or_default()
                .apply(d, learnt, &cx);
        }
        raw
    }

    /// The roaming holds (FR-HEALTH-3, PK12-D17) after every change of the
    /// view. `start`, after a routing notification: a path `up` whose device
    /// has just lost its carrier starts its hold here, at the loss, so that
    /// nothing the view does before the next pass escapes it (Fable
    /// PK12B-F3); the pass never starts one. Then every hold ends as soon as
    /// the view breaks one of its conditions, so that a value removed and
    /// added again ends it although the end state looks the same, unless
    /// the failure is an observed expiry its re-read has not confirmed yet
    /// (PK12-D17, Fable PK12B-F4); a hold past its time ends here too. No
    /// clock read and no discovery while no path holds or loses its carrier.
    fn check_holds(&mut self, start: bool) {
        // A carrier back ends the episode.
        for p in self.paths.values_mut() {
            if p.episode
                && p.discovered
                    .as_ref()
                    .and_then(|d| d.ifindex)
                    .and_then(|i| self.system.links.get(&i))
                    .is_some_and(|l| l.lower_up)
            {
                p.episode = false;
            }
        }
        let starting: BTreeSet<PathKey> = self
            .paths
            .iter()
            .filter(|_| start)
            .filter(|(_, p)| !p.episode && p.hold.is_none() && p.machine.is_ready() && p.machine.is_up())
            .filter(|(_, p)| {
                p.discovered
                    .as_ref()
                    .and_then(|d| d.ready.as_ref().ok())
                    .and_then(|r| self.system.links.get(&r.ifindex))
                    .is_some_and(|l| l.up && !l.lower_up)
            })
            .map(|(k, _)| *k)
            .collect();
        if starting.is_empty() && self.paths.values().all(|p| p.hold.is_none()) {
            return;
        }
        let boottime_ms = now_ms();
        for (key, p) in &mut self.paths {
            if p.hold.as_ref().is_some_and(|h| h.expired(boottime_ms)) {
                info!(uplink = key.uplink.get(), family = %key.family, "roaming hold ended: the carrier stayed lost");
                p.hold = None;
            }
        }
        let wanted: BTreeSet<PathKey> = self
            .paths
            .iter()
            .filter(|(k, p)| p.hold.is_some() || starting.contains(k))
            .map(|(k, _)| *k)
            .collect();
        if wanted.is_empty() {
            return;
        }
        let raw = self.discover_on_copies(|k| wanted.contains(k));
        let mut failing = Vec::new();
        for (key, p) in &mut self.paths {
            let Some(d) = raw.get(key) else { continue };
            if starting.contains(key) {
                p.episode = true;
                p.hold_reread = None;
                let hold = p
                    .discovered
                    .as_ref()
                    .and_then(|prev| crate::hold::Hold::start(prev, d, boottime_ms));
                match hold {
                    // Owner's decision 30: a link flapping is held once.
                    Some(_) if crate::hold::too_soon(p.hold_returned, p.since_ms, boottime_ms) => {
                        info!(uplink = key.uplink.get(), family = %key.family, "carrier lost after less than a minute up since the line last came back (it has returned through the roaming hold before): no hold, the usual passed rounds bring it back");
                    }
                    Some(h) => {
                        info!(uplink = key.uplink.get(), family = %key.family, "carrier lost: roaming hold for up to 5 s");
                        p.hold = Some(h);
                    }
                    None => {}
                }
            } else if let Some(h) = &p.hold {
                if h.continues(d) {
                    p.hold_reread = None;
                } else {
                    failing.push((*key, h.waits_for_route(d)));
                }
            }
        }
        for (key, route_only) in failing {
            if route_only && self.defer_expiry(key) {
                continue;
            }
            info!(uplink = key.uplink.get(), family = %key.family, "roaming hold ended: a condition failed during the carrier loss");
            if let Some(p) = self.paths.get_mut(&key) {
                p.hold = None;
            }
        }
    }

    /// The hold of `key` has its default route in the view, through its
    /// device, with an observed expiry already passed: not confirmed until
    /// its table is read again (PK12-D17, FR-DISC-5). The re-read is
    /// queued here if the pass has not queued it yet (Codex PK12B-C18); its
    /// arm checks the hold again on the table as read, where a route still
    /// past its expiry is confirmed and ends the hold (C20, Fable F8).
    fn defer_expiry(&mut self, key: PathKey) -> bool {
        let family = key.family;
        let Some(p) = self.paths.get(&key) else { return false };
        let Some(h) = &p.hold else { return false };
        let needed = p.hold_reread;
        let Some(discover::Support::Default { table, metric, nexthop }) = h.support() else {
            return false;
        };
        let now = std::time::Instant::now();
        let ifindex = h.path().ifindex;
        let expired = self
            .system
            .routes_in(family, table)
            .take_while(|r| r.is_default())
            .any(|r| {
                r.metric == metric
                    && r.nexthop_id == nexthop
                    && r.expired(now)
                    && r.nexthops.iter().any(|n| n.ifindex == ifindex)
            });
        if !expired {
            return false;
        }
        // The re-reads completed: every one sent, but the one in flight.
        let completed = self.rereads_sent - u64::from(self.reread_flight.is_some());
        match needed {
            Some(n) if completed >= n => false,
            Some(_) => true,
            None => {
                // The next one sent, which holds what `reread` holds then:
                // a read already in flight may predate the expiry (F9), and
                // one queued again by others never hides it (C22).
                self.reread.insert((family, table));
                self.dirty = true;
                if let Some(p) = self.paths.get_mut(&key) {
                    p.hold_reread = Some(self.rereads_sent + 1);
                }
                true
            }
        }
    }

    /// The history of the view is lost (an overrun): no hold can show its
    /// continuity (PK12-D10).
    fn end_holds(&mut self) {
        for (key, p) in &mut self.paths {
            // Until the carrier is back: what happened meanwhile is unknown.
            p.episode = true;
            if p.hold.take().is_some() {
                info!(uplink = key.uplink.get(), family = %key.family, "roaming hold ended: notifications were lost");
            }
        }
    }

    /// After `evaluate` ran on the resynchronised view: the paths left in
    /// doubt are probed (their immediate round is pending), or were
    /// replaced or stopped by it.
    fn finish_resume(&mut self) {
        self.resume_pending.clear();
    }

    /// The mark assignment of every configured path: its interface's
    /// current name (FR-CFG-12), which a reload or a rename may change
    /// while the uplink keeps its id; none without a name.
    fn assignments(&self) -> BTreeSet<Assignment> {
        self.cfg
            .uplinks
            .iter()
            .filter_map(|u| Some((u, self.identification.uplink(u.id)?)))
            .flat_map(|(u, name)| {
                u.families()
                    .map(move |family| (PathKey { uplink: u.id, family }, name.to_owned()))
            })
            .collect()
    }

    /// Whether the settings of `scope` that matter to `family` (`None`: all
    /// of them) are pending without an earlier application: the
    /// prerequisite of readiness is not met (FR-DISC-7). Settings that are
    /// only checked (`manage_sysctls = false`) are never a prerequisite.
    fn sysctls_unapplied(&self, scope: &SysctlScope, family: Option<Family>) -> bool {
        if !self.cfg.routing.manage_sysctls || !self.sysctls_pending.contains(scope) {
            return false;
        }
        let Some((applied, true)) = self.sysctls_applied.get(scope) else {
            return true;
        };
        // Once a scope's settings were applied, a reload's new ARP pair
        // (FR-SYS-5), which routing does not depend on, does not take its
        // paths out while it is applied: only FR-SYS-2's settings do.
        let wanted = self.wanted_sysctls_of(scope).map(|j| j.0).unwrap_or_default();
        !wanted
            .iter()
            .filter(|s| family.is_none() || s.family.is_none() || s.family == family)
            .filter(|s| !s.key.ends_with("/arp_ignore") && !s.key.ends_with("/arp_announce"))
            .all(|s| applied.contains(s))
    }

    /// The wanted settings of every scope, and whether they are managed.
    fn wanted_sysctls(&self) -> BTreeMap<SysctlScope, SysctlJob> {
        let manage = self.cfg.routing.manage_sysctls;
        // The global scope even without a setting; each interface's with
        // its first one.
        let mut m: BTreeMap<SysctlScope, SysctlJob> = BTreeMap::from([(SysctlScope::Global, (Vec::new(), manage))]);
        for s in sysctl::desired(&self.cfg, &self.identification) {
            m.entry(sysctl_scope(&s))
                .or_insert_with(|| (Vec::new(), manage))
                .0
                .push(s);
        }
        m
    }

    /// The entry of `scope` in [`Self::wanted_sysctls`], without building
    /// the others.
    fn wanted_sysctls_of(&self, scope: &SysctlScope) -> Option<SysctlJob> {
        let interface = match scope {
            SysctlScope::Global => None,
            SysctlScope::Interface(i) => Some(i.as_str()),
        };
        let settings: Vec<sysctl::Setting> = match interface {
            None => sysctl::desired(&self.cfg, &self.identification)
                .into_iter()
                .filter(|s| s.interface.is_none())
                .collect(),
            Some(i) => sysctl::desired_on(&self.cfg, &self.identification, i),
        };
        (*scope == SysctlScope::Global || !settings.is_empty()).then_some((settings, self.cfg.routing.manage_sysctls))
    }

    /// Every scope of the desired settings: the global ones, then each
    /// interface's.
    fn sysctl_scopes(&self) -> Vec<SysctlScope> {
        let interfaces: BTreeSet<String> = sysctl::desired(&self.cfg, &self.identification)
            .into_iter()
            .filter_map(|s| s.interface)
            .collect();
        std::iter::once(SysctlScope::Global)
            .chain(interfaces.into_iter().map(SysctlScope::Interface))
            .collect()
    }

    /// Gives the pending sysctls to the persistence lane, before the routes
    /// and rules that rely on them (FR-REC-3): the interfaces' first, then
    /// the global ones unless `global` is false (their retry waits for its
    /// backoff). An interface whose settings are pending or failed keeps its
    /// paths not ready; it is retried with its own backoff, and no other
    /// interface waits for it (FR-DISC-7).
    fn dispatch_sysctls(&mut self, global: bool) {
        self.dispatch_names();
        let mut scopes: Vec<SysctlScope> = self.sysctls_pending.iter().cloned().collect();
        // Interfaces first: a failure of the global settings does not keep
        // them from their own.
        scopes.sort_by_key(|s| *s == SysctlScope::Global);
        for scope in scopes {
            if self.sysctls_flight.contains_key(&scope) {
                continue;
            }
            match &scope {
                SysctlScope::Interface(i) if self.sysctl_retries.get(i).is_some_and(|r| Instant::now() < r.at) => {
                    continue;
                }
                // A rename's settings wait for the manifest's move
                // (write-ahead, PK12-D20).
                SysctlScope::Interface(i)
                    if self.names_owed.renames_to(i)
                        || self.names_flight.as_ref().is_some_and(|(_, n)| n.renames_to(i)) =>
                {
                    continue;
                }
                SysctlScope::Global if !global => continue,
                _ => {}
            }
            let wanted = self.wanted_sysctls_of(&scope).unwrap_or_default();
            // The device the settings are for: the lane writes nothing if
            // its name is another device's by then (Codex PK12A-C3).
            let ifindex = match &scope {
                SysctlScope::Interface(i) => self
                    .identification
                    .uplink_named(i)
                    .and_then(|id| self.identification.device(crate::identify::Block::Uplink(id)))
                    .map(|d| d.index),
                SysctlScope::Global => None,
            };
            let seq = self.next_seq();
            let job = PersistJob::Sysctls {
                seq,
                ifindex,
                scope: scope.clone(),
                settings: wanted.0.clone(),
                manage: wanted.1,
                repair: self.sysctls_repair.contains(&scope),
            };
            match self.lanes.persist(job) {
                Ok(()) => {
                    // Kept for the retry when the lane was full (PK7-F19).
                    self.sysctls_repair.remove(&scope);
                    self.sysctls_flight.insert(scope, (seq, wanted));
                }
                // Retried by the next pass.
                Err(Lost::Full) => self.dirty = true,
                Err(Lost::Closed) => self.lost(),
            }
        }
    }

    /// A completed sysctl application (FR-REC-5, FR-DISC-7).
    fn sysctls_done(&mut self, seq: u64, scope: SysctlScope, result: std::result::Result<Vec<String>, String>) {
        if !matches!(self.sysctls_flight.get(&scope), Some((s, _)) if *s == seq) {
            // Superseded by a reload: applied again if still wanted.
            return;
        }
        let Some((_, job)) = self.sysctls_flight.remove(&scope) else {
            return;
        };
        // A completion that leaves the scope's settings as they were applied
        // (a full reconciliation's re-check, FR-REC-6, or a reload's
        // re-application of an unchanged scope) changes nothing a pass
        // reads while other scopes are still pending: only the last one
        // wakes it (the generation counts as applied once none is pending),
        // so the re-check costs one pass, not one per interface. Anything else
        // wakes it: a repair, a failure, a retry or failure to clear, a
        // job that differs from the one applied, an installation that may
        // advance, a scope a full lane left undispatched.
        let unchanged = matches!(&result, Ok(repaired) if repaired.is_empty())
            && self.sysctls_applied.get(&scope) == Some(&job)
            && match &scope {
                SysctlScope::Interface(i) => {
                    !self.sysctl_retries.contains_key(i) && !self.sysctls_failed.contains_key(i)
                }
                SysctlScope::Global => !self.backoffs.contains_key(SYSCTL_ATTEMPT),
            };
        let others_in_flight = self
            .sysctls_pending
            .iter()
            .filter(|s| **s != scope)
            .all(|s| self.sysctls_flight.contains_key(s));
        let last = !self.sysctls_pending.iter().any(|s| *s != scope);
        if !(unchanged && others_in_flight && !last && !self.installing) {
            self.dirty = true;
        }
        match (result, &scope) {
            (Ok(repaired), _) => {
                // FR-REC-6: a setting found changed is set again as a repair
                // of kind `sysctl`, counted as a third party's (FR-COEX-4).
                for key in repaired {
                    warn!("{} was changed by a third party: set again", sysctl::dotted(&key));
                    self.count_removal(RepairedKind::Sysctl, Removed::Setting(key.to_string()));
                }
                self.sysctls_pending.remove(&scope);
                self.sysctls_applied.insert(scope.clone(), job);
                if scope == SysctlScope::Global {
                    self.backoffs.remove(SYSCTL_ATTEMPT);
                }
                if let SysctlScope::Interface(i) = &scope {
                    self.sysctl_retries.remove(i);
                    self.sysctls_failed.remove(i);
                }
            }
            (Err(e), SysctlScope::Interface(i)) => {
                let i = i.clone();
                self.sysctls_applied.remove(&scope);
                crate::metrics::Totals::count(&mut self.totals().apply_failures, FailureKind::Sysctl);
                error!(interface = %i, kind = "sysctl", "apply_failed: set sysctls: {e}");
                self.pending_events.push(failure_event(
                    &format!("set sysctls of {i}"),
                    FailureKind::Sysctl,
                    None,
                    None,
                ));
                self.apply_failed(&format!("set sysctls of {i}"));
                self.sysctls_failed.insert(i.clone(), e);
                let r = Retry::after(self.sysctl_retries.get(&i));
                self.sysctl_retries.insert(i, r);
            }
            (Err(e), SysctlScope::Global) => {
                self.sysctls_applied.remove(&scope);
                self.failed(
                    Failure::new("set sysctls", FailureKind::Sysctl, e),
                    SYSCTL_ATTEMPT.to_owned(),
                )
            }
        }
    }

    /// When the replacement an overrun owes may start: its spacing after the
    /// previous such replacement's start.
    fn overrun_next(&self) -> Option<Instant> {
        self.overrun_attempt.map(|a| a + self.overrun_spacing)
    }

    /// Whether the attempt `key` is waiting for its backoff (FR-REC-5).
    fn backing_off(&self, key: &str) -> bool {
        self.backoffs.get(key).is_some_and(|r| Instant::now() < r.at)
    }

    /// One reconciliation pass (design note 7 D3): plans, diffs, and hands
    /// the first operations to the Reconciler (a bounded batch of netlink
    /// operations up to the nftables step) or the nftables step to its
    /// lane. The next pass, after the completion, diffs again from what the
    /// kernel then shows.
    fn step(&mut self) {
        self.planned = false;
        self.last_pass = Instant::now();
        self.admit_probers();
        self.trials();
        // The names owed to the manifest, whatever else is pending (Fable
        // PK12A-F9).
        self.dispatch_names();
        // FR-REC-3: sysctls before the routes and rules that rely on them.
        if !self.sysctls_pending.is_empty() {
            let global = !self.backing_off(SYSCTL_ATTEMPT);
            self.dispatch_sysctls(global);
        }
        if self.installing {
            if !self.sysctls_flight.is_empty() {
                return;
            }
            self.installing = false;
        }
        // FR-DISC-7: until the global settings are applied, a pass makes
        // only the withdrawals FR-HEALTH-5 requires (PK7-R6); so too until
        // offload objects a previous run left are removed (IMPL-7).
        let gated = (!self.sysctls_pending.is_empty() && self.sysctls_unapplied(&SysctlScope::Global, None))
            || self.offload.left_at_start;
        self.reread_expired();
        // The outcome of the batch in flight is observed first. A pass may
        // run while a dump is in flight: the dump's result, then the
        // notifications that follow it, correct the view (design note 7 D2).
        if self.batch_flight.is_some() {
            debug!("pass waits for the batch in flight");
            return;
        }
        // IMPL-4 (PK7-D19, PK7-D21): an uncertain, failed or already-done
        // outcome is observed before any further work: the confirming read
        // comes first, and only its success ends the confirmation.
        let retrying = self.backing_off(CONFIRM_ATTEMPT);
        if !self.reread.is_empty() && self.reread_flight.is_none() && !retrying {
            let tables: Vec<observer::Reread> = self
                .reread
                .iter()
                .map(|&table| observer::Reread {
                    table,
                    known: self
                        .system
                        .routes
                        .keys()
                        .filter(|k| (k.0, k.1) == table)
                        .copied()
                        .collect(),
                })
                .collect();
            debug!(tables = ?tables.iter().map(|t| t.table).collect::<Vec<_>>(), "re-reading tables");
            let request = observer::Request::Reread {
                scope: self.scope.clone(),
                tables,
            };
            match self.observer.try_send(request) {
                Ok(()) => {
                    self.reread_flight = Some(std::mem::take(&mut self.reread));
                    // Numbered, for the roaming hold's confirmation of an
                    // expiry (FR-HEALTH-3, PK12-D17).
                    self.rereads_sent += 1;
                }
                Err(mpsc::error::TrySendError::Full(_)) => self.dirty = true,
                Err(mpsc::error::TrySendError::Closed(_)) => self.lost(),
            }
        }
        if self.rules_flight.is_none()
            && !retrying
            && let Some(deleted) = self.rules_reread.take()
        {
            let request = observer::Request::Rules {
                absent: deleted.clone(),
            };
            match self.observer.try_send(request) {
                Ok(()) => self.rules_flight = Some(deleted),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.rules_reread = Some(deleted);
                    self.dirty = true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => self.lost(),
            }
        }
        // The producers' snapshot of the pass (design note 9, PK9-D13,
        // PK9-D17): derived once from the view, before the table and the
        // repair below, it gives both the table's transports and the
        // planner's overlays.
        self.overlays.derive(&self.cfg, &self.system);
        // The windows before the overlays' findings, which follow an
        // expiry in the same pass (FR-ROUTE-7).
        self.bootstrap_pass();
        self.observe_overlays();
        self.refresh_connect();
        // The observed escapes' selectors stay in the table (FR-REC-2).
        let mut transports = reconcile::escaped_transports(&self.system, self.layout, self.protocol);
        transports.extend(self.overlays.transports());
        // The local networks from the whole view, before the table (FR-KS-12,
        // CG-F2): startup, resynchronisations, replacements and repairs
        // re-derive them by construction.
        self.derive_local();
        let local = if self.cfg.routing.overlay_kill_switch_allow_local_network {
            crate::localnet::elements(&self.local)
        } else {
            BTreeMap::new()
        };
        let inputs = TableInputs {
            identified: self.table_names(),
            transports,
            local,
            windows: self.table_windows(),
            offload: self.nft_inputs.offload.clone(),
        };
        if inputs != self.nft_inputs {
            self.nft_inputs = inputs;
            self.nft_table = nft_table(&self.cfg, &self.nft_inputs);
        }
        let managed = self.cfg.firewall.mode == FirewallMode::Managed;
        let table = Arc::clone(&self.nft_table);
        let overrun_ready = self.overrun_due && self.overrun_next().is_none_or(|w| Instant::now() >= w);
        // Design note 7 D8: with the kill switch on, the repair of PolyWAN's
        // own table (missing or altered, its structure unchanged) waits for
        // nothing unrelated: missing rules fail closed, a missing filter
        // leaks. Not for a confirming read (CG-R4), an unrelated rule's
        // backoff nor FR-DISC-7's gate (PK7-R12).
        let repair = managed
            && self.cfg.routing.overlay_kill_switch
            && (self.nft_missing || overrun_ready)
            && self.nft_applied.as_ref().is_some_and(|(t, _)| t.same_listing(&table))
            && !self.backing_off(NFT_ATTEMPT);
        if !self.confirm.is_empty() || self.rules_reread.is_some() || self.rules_flight.is_some() {
            debug!(tables = ?self.confirm, rules = self.rules_reread.is_some() || self.rules_flight.is_some(), "pass waits for a confirming read");
            if repair && self.nft_flight.is_none() && !nftctl::retiring() {
                let configured = self.assignments();
                self.dispatch_nft(table, configured, overrun_ready);
            }
            return;
        }
        let mut input = self.evaluate();
        input.overlays = self.overlays.inputs();
        let configured = self.assignments();
        // A transaction in flight keeps the nftables step as the barrier
        // until its outcome is known, also when the configuration went back
        // to the applied one meanwhile (FR-REC-3, FR-REC-9).
        // A retirement in flight is no barrier: it changes nothing the
        // orders rely on (assignments, structure), so routing operations
        // never wait behind back-to-back retirements (security M1 of 3b1).
        // Withheld offload objects always make a step, which consumes them,
        // whatever an inspection found meanwhile (Fable PK11A-F42).
        let withheld = self.offload.withheld.is_some();
        let nft_pending = managed
            && (self.nft_missing
                || overrun_ready
                || withheld
                || self.nft_flight.as_ref().is_some_and(|f| !f.retire_only())
                || !self.nft_applied.as_ref().is_some_and(|(t, _)| same_table(t, &table)));
        let new_paths = if managed && self.phase != reconcile::Phase::Installing {
            let installed = self.nft_applied.as_ref().map(|(_, a)| a).or(self.nft_adopted.as_ref());
            // Only the assignments that the transaction in flight keeps are
            // counted on.
            let surviving: Option<BTreeSet<Assignment>> = match (installed, &self.nft_flight) {
                (Some(i), Some(f)) => Some(i.intersection(&f.configured).cloned().collect()),
                (i, _) => i.cloned(),
            };
            unassigned(&configured, surviving.as_ref())
        } else {
            BTreeSet::new()
        };
        let mut desired = plan::plan(&self.cfg, &input);
        // FR-REC-3: the transition guard while local policy rules change,
        // kept by intent until they are consistent (PK7-D16).
        self.guard_intent = reconcile::guarded_families(
            &self.system,
            self.layout,
            self.protocol,
            &desired,
            self.phase,
            &self.guard_intent,
            self.applied_rules.as_ref().map(|(_, r)| r),
        );
        for family in &self.guard_intent {
            desired.rules.insert(self.layout.transition_guard(*family));
        }
        if self
            .last_desired
            .as_ref()
            .is_none_or(|(d, t, digest)| *d != desired || !same_table(t, &table) || *digest != self.cfg.digest)
        {
            self.desired_generation += 1;
            self.last_desired = Some((desired.clone(), Arc::clone(&table), self.cfg.digest.clone()));
        }
        self.planned = true;
        let portal_waits = self.portal_waits();
        let before = (!new_paths.is_empty() || portal_waits).then(|| {
            let mut reduced = plan::without(&input, &new_paths);
            if portal_waits {
                reduced.portal = None;
            }
            plan::plan(&self.cfg, &reduced)
        });
        let families: Vec<Family> = Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)).collect();
        // The transport selectors whose elements the applied table holds
        // (FR-REC-2): none while it is missing (design note 7 D5).
        let elements: BTreeSet<(u32, u32)> = match &self.nft_applied {
            Some((t, _)) if !self.nft_missing => t.transport_elements(),
            _ => BTreeSet::new(),
        };
        let ops = reconcile::diff(
            &self.system,
            &DiffInput {
                layout: self.layout,
                protocol: self.protocol,
                families: &families,
                before_nft: before.as_ref().unwrap_or(&desired),
                desired: &desired,
                nft_pending,
                phase: self.phase,
                managed,
                elements: &elements,
                withdrawals_only: gated,
            },
        );
        // FR-COEX-4: while repairs of a kind are suspended, artifacts that a
        // third party removed come back only with a full reconciliation.
        let full = std::mem::take(&mut self.full_pass);
        if full {
            self.held_rules.clear();
            self.held_routes.clear();
        }
        // A hold lasts while the desired state wants exactly the artifact
        // removed: a change of it (a drain, an undrain, a reload) is
        // installed, never held, and a hold it made obsolete goes (PK7-R13).
        let protocol = self.protocol;
        // The kill switch's artifacts are never held while it is on, also
        // when it was enabled after the hold (FR-KS-8, CG-R6).
        let (layout, kill_switch, kinds) = (
            self.layout,
            self.cfg.routing.overlay_kill_switch,
            &self.kill_switch_kinds,
        );
        self.held_rules.retain(|h| {
            desired.rules.iter().any(|r| h.is(r, protocol))
                && !(kill_switch && layout.kind(h.priority).is_some_and(|k| kinds.contains(&k)))
        });
        self.held_routes.retain(|h| desired.routes.get(&h.key()) == Some(h));
        // A landing that an addition's `goto` targets is installed before
        // it, never held (FR-ROUTE-3, CG-R5): the hold goes, as for a change
        // (PK7-R13).
        let targets: BTreeSet<(Family, u32)> = ops
            .iter()
            .filter_map(|op| match op {
                Op::AddRule(r) if !self.held_rules.iter().any(|h| h.is(r, protocol)) => match r.action {
                    plan::Action::Goto(p) => Some((r.family, p)),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        self.held_rules.retain(|h| !targets.contains(&(h.family, h.priority)));
        let count = ops.len();
        let ops: Vec<Op> = ops
            .into_iter()
            .filter(|op| match op {
                Op::AddRule(r) => !self.held_rules.iter().any(|h| h.is(r, self.protocol)),
                Op::ReplaceRoute(r) => !self.held_routes.contains(r),
                _ => true,
            })
            .collect();
        if ops.len() != count {
            debug!(
                held = count - ops.len(),
                "repairs held until the next full reconciliation"
            );
        }
        // FR-REC-5: an operation in its backoff is skipped; a rule's also
        // holds back what follows it (the orders make each depend on those
        // before it), a route's only itself (routes of different tables are
        // independent). Backoffs of operations no longer wanted are dropped.
        // (The keys are formatted only when a backoff exists.)
        // A confirming read's backoff lasts while a read is owed or in
        // flight (CG-R2): only its success ends it.
        if !self.backoffs.is_empty() {
            let wanted: BTreeSet<String> = ops.iter().map(op_key).collect();
            let reading = !self.reread.is_empty()
                || self.reread_flight.is_some()
                || self.rules_reread.is_some()
                || self.rules_flight.is_some();
            self.backoffs.retain(|k, _| {
                wanted.contains(k)
                    || [SYSCTL_ATTEMPT, NFT_ATTEMPT, RELINQUISH_ATTEMPT, OFFLOAD_REMOVAL_ATTEMPT].contains(&k.as_str())
                    || (reading && k == CONFIRM_ATTEMPT)
            });
        }
        if !nft_pending {
            self.backoffs.remove(NFT_ATTEMPT);
        }
        let mut held = false;
        let mut runnable = Vec::new();
        let with_table = ops.iter().any(|o| matches!(o, Op::ApplyNft));
        let mut chain_held = false;
        let mut route_held = false;
        for op in ops {
            let route = op.is_route();
            // A route in its backoff holds back what follows its stage
            // (PK7-D13): the routes after it still run.
            if route_held && !route {
                chain_held = true;
                break;
            }
            let waiting = match &op {
                Op::ApplyNft => self.backing_off(NFT_ATTEMPT),
                op => !self.backoffs.is_empty() && self.backing_off(&op_key(op)),
            };
            if !waiting {
                runnable.push(op);
                continue;
            }
            held = true;
            if route {
                route_held = true;
            } else {
                chain_held = !matches!(op, Op::ApplyNft);
                break;
            }
        }
        // Leftovers the start could not remove go with a replacement too,
        // whatever the repair's conditions (Codex PK11A-R44); never over a
        // hold (FR-COEX-4), where the removal by name keeps retrying (R45).
        let leftovers = managed && !self.held_table && self.offload.left_at_start && !self.backing_off(NFT_ATTEMPT);
        if (chain_held && with_table || gated) && (repair || leftovers) {
            runnable.push(Op::ApplyNft);
        }
        // IMPL-4: while the nftables lane applies a transaction, the
        // operations before the nftables step still run (withdrawals among
        // them); those after it wait for the application's completion, and
        // for the retirements of the `nft` children that ended (PK7-D27).
        let nft_busy = self.nft_flight.is_some() || nftctl::retiring();
        let ops: Vec<Op> = if nft_busy {
            runnable
                .into_iter()
                .take_while(|o| !matches!(o, Op::ApplyNft))
                .collect()
        } else {
            runnable
        };
        if ops.is_empty() {
            if held || nft_busy || gated || self.relinquish.is_some() {
                debug!(
                    held,
                    nft_flight = self.nft_flight.is_some(),
                    retiring = nftctl::retiring(),
                    gated,
                    "pass waits"
                );
                return;
            }
            self.nothing_to_do();
            return;
        }
        // Something to repair: not the pass that ends
        // `offload_retirement_failed` (FR-OFL-9).
        self.offload.failed_check = false;
        for op in &ops {
            debug!("{op}");
        }
        if matches!(ops[0], Op::ApplyNft) {
            self.dispatch_nft(table, configured, overrun_ready);
            return;
        }
        let batch: Vec<Op> = ops
            .into_iter()
            .take_while(|o| !matches!(o, Op::ApplyNft))
            .take(reconcile::BATCH)
            .collect();
        let seq = self.next_seq();
        match self
            .reconciler
            .try_send(reconcile::Request::Execute(reconcile::Batch { seq, ops: batch }))
        {
            Ok(()) => self.batch_flight = Some(seq),
            Err(mpsc::error::TrySendError::Full(_)) => self.dirty = true,
            Err(mpsc::error::TrySendError::Closed(_)) => self.lost(),
        }
    }

    /// FR-KS-4 (Fable PK12-F8): with the kill switch on in managed mode,
    /// the portal-login window's route (T + 96) follows its authorisation:
    /// the state before the nftables step is planned without the window
    /// while the installed table does not hold its element, unexpired, so
    /// that the diff installs the route after the table; a valid
    /// authorisation lets an extension keep it, and withdrawals stay early.
    /// While a change of the table is in flight the installed windows are
    /// unknown (CG-R12): an authorisation seen installed for this window
    /// is taken to last, since the window's element only changes its
    /// deadline while the window lasts, so that an extension never
    /// withdraws the route (Codex PK12C-C1). The route's re-addition after
    /// the table relies on `diff` ordering it behind the nftables step:
    /// a table without the window's element always differs from the one
    /// with it (`same_table` compares the elements with their deadlines), so
    /// a waiting route always comes with that step (Fable PK12C-F3).
    fn portal_waits(&mut self) -> bool {
        let Some(id) = self.portal.uplink() else {
            return false;
        };
        if !crate::portal::authorises(&self.cfg) {
            self.portal.set_authorised(None);
            return false;
        }
        match self.applied_routing().windows {
            Some(w) => {
                // Its installed deadline (the earliest family's), not the
                // window's end, which an extension moves first (Codex
                // PK12C-C11).
                let until = w
                    .get(&nft::portal_set(id))
                    .and_then(|v| v.iter().map(|(_, d)| *d).min());
                self.portal.set_authorised(until);
                until.is_none()
            }
            // Not while the table is known missing or altered (a third
            // party's change, Fable PK12C-F1): the element may be gone; the
            // repair, an nftables step, comes first.
            None => !(self.portal.authorised(now_ms()) && !self.nft_missing),
        }
    }

    /// FR-KS-12's local networks from the view (design note 9 D12), which
    /// also classify the kill switch's rejections; none while it is off.
    fn derive_local(&mut self) {
        // FR-KS-12: a route of main whose known expiry passed leaves the
        // local networks only once its re-read shows it still expired: its
        // family's expired routes are held while the re-read of main is
        // owed or in flight (PK9-F44: an advertisement refreshes a lifetime
        // without a notification); everything else follows the view
        // (PK9-R18).
        let main = crate::netlink::msg::TABLE_MAIN;
        let held: BTreeSet<Family> = Family::ALL
            .into_iter()
            .filter(|f| {
                self.reread.contains(&(*f, main))
                    || self.reread_flight.as_ref().is_some_and(|r| r.contains(&(*f, main)))
            })
            .collect();
        // The record follows the overlays whatever the kill switch: turned
        // on while the VPN is down, it has their cut (PK9-F51).
        self.remember_overlays();
        let local = if self.cfg.routing.overlay_kill_switch {
            let remembered = remembered_cuts(&self.cfg, &self.overlay_record, &self.overlay_allowed);
            crate::localnet::derive(
                &self.cfg,
                &self.identification,
                &self.system,
                &self.scope,
                &self.overlays.current,
                &remembered,
                std::time::Instant::now(),
                &held,
            )
        } else {
            BTreeMap::new()
        };
        if local != self.local {
            self.local = local;
            self.refresh_record();
        }
    }

    /// Updates the overlay record from the derived overlays present now,
    /// forgets the overlays no longer declared, and writes it when it
    /// changed (FR-KS-12, IMPL-5); a failed write is tried again after
    /// [`RECORD_RETRY`] (PK9-R21).
    fn remember_overlays(&mut self) {
        let cuts = crate::localnet::present_cuts(&self.system, &self.scope, &self.overlays.current);
        self.overlays_routing = cuts
            .iter()
            .filter(|(_, p)| !p.is_empty())
            .map(|(i, _)| i.clone())
            .collect();
        let mut record = self.overlay_record.clone();
        record
            .overlays
            .retain(|i, _| self.cfg.overlays.iter().any(|o| &o.interface == i));
        for o in self.overlays.current.iter().filter(|o| o.outcome.derived().is_some()) {
            let present = cuts.get(&o.interface).map_or(&[][..], Vec::as_slice);
            let entry = record.overlays.entry(o.interface.clone()).or_default();
            entry.tailscale |= o.outcome.kind() == Some(crate::overlay::Kind::Tailscale);
            let before: Vec<ipnet::IpNet> = entry.prefixes.iter().filter_map(|p| p.parse().ok()).collect();
            entry.prefixes = crate::localnet::remembered(present, &before)
                .iter()
                .map(ToString::to_string)
                .collect();
        }
        if record != self.overlay_record {
            self.overlay_record = record;
            self.overlay_record_owed = true;
        }
        let due = self.overlay_record_retry.is_none_or(|t| std::time::Instant::now() >= t);
        if self.overlay_record_owed && !self.overlay_record_flight && due {
            match self.lanes.persist(PersistJob::Overlays(self.overlay_record.clone())) {
                Ok(()) => {
                    self.overlay_record_owed = false;
                    self.overlay_record_flight = true;
                }
                Err(Lost::Full) => self.dirty = true,
                Err(Lost::Closed) => self.lost(),
            }
        }
    }

    /// The overlay record's write completed: a failure keeps it owed, tried
    /// again after [`RECORD_RETRY`] (PK9-R21).
    fn overlays_written(&mut self, result: Result<(), String>) {
        self.overlay_record_flight = false;
        match result {
            Ok(()) => self.overlay_record_retry = None,
            Err(e) => {
                warn!(
                    "overlay record not written, tried again in {}s: {e}",
                    RECORD_RETRY.as_secs()
                );
                self.overlay_record_owed = true;
                self.overlay_record_retry = Some(std::time::Instant::now() + RECORD_RETRY);
            }
        }
        if self.overlay_record_owed {
            self.dirty = true;
        }
    }

    /// Each declared overlay's interface and whether it needs a bootstrap
    /// window (FR-KS-10): a WireGuard device's complete read, tailscaled's
    /// state for a Tailscale overlay.
    fn bootstrap_observed(&self) -> BTreeMap<String, crate::bootstrap::Observed> {
        use crate::bootstrap::{Need, Observed};
        let tailscale = self.overlays.tailscale().map(|o| o.interface.as_str());
        self.overlays
            .current
            .iter()
            .map(|o| {
                let (need, can_send) = match o.ifindex {
                    None => (Need::Absent, false),
                    Some(_) if tailscale == Some(o.interface.as_str()) => match &self.tailscale.state {
                        Some(s) if s.starting() => (Need::Bootstrap, false),
                        Some(s) if s.running() => (Need::Ready, true),
                        _ => (Need::Unknown, false),
                    },
                    Some(i) => match self.overlays.peers(&o.interface, i) {
                        Some(p) if p.all_endpointed() => (Need::Ready, true),
                        Some(p) => (Need::Bootstrap, !p.cannot_send()),
                        None => (Need::Unknown, false),
                    },
                };
                (
                    o.interface.clone(),
                    Observed {
                        ifindex: o.ifindex,
                        need,
                        can_send,
                    },
                )
            })
            .collect()
    }

    /// The uplinks with a ready path.
    fn ready_uplinks(&self) -> BTreeSet<UplinkId> {
        self.paths
            .iter()
            .filter(|(_, p)| p.machine.is_ready())
            .map(|(k, _)| k.uplink)
            .collect()
    }

    /// FR-KS-10's windows in a pass: closings, triggers, an opening's record
    /// to write; the devices of open windows are read once a second.
    fn bootstrap_pass(&mut self) {
        let observed = self.bootstrap_observed();
        let ready = self.ready_uplinks();
        let mut seq = self.seq;
        let (events, write) = self.windows.evaluate(&self.cfg, &observed, &ready, now_ms(), || {
            seq += 1;
            seq
        });
        self.seq = seq;
        if !events.is_empty() {
            self.status_dirty = true;
            self.pending_events.extend(events);
        }
        if let Some(w) = write {
            let job = PersistJob::Window {
                seq: w.seq,
                record: w.record,
            };
            match self.lanes.persist(job) {
                Ok(()) => {}
                Err(Lost::Full) => {
                    // Nothing written: the next pass tries again.
                    self.windows.requeue(w.seq);
                    self.dirty = true;
                }
                Err(Lost::Closed) => self.lost(),
            }
        }
        self.overlays.poll_fast(self.windows.polled());
    }

    /// The window record's write for an opening completed (FR-KS-10).
    fn window_written(&mut self, seq: u64, result: std::result::Result<(), String>) {
        let observed = self.bootstrap_observed();
        let ready = self.ready_uplinks();
        let events = self
            .windows
            .written(seq, result, &self.cfg, &observed, &ready, now_ms());
        if !events.is_empty() {
            self.status_dirty = true;
            self.pending_events.extend(events);
        }
        self.dirty = true;
    }

    /// The overlays' state after a derivation: findings, events, the
    /// degradation (FR-ROUTE-7, FR-KS-5).
    fn observe_overlays(&mut self) {
        let authorised = match &self.nft_applied {
            Some((t, _)) if !self.nft_missing => t.transport_elements(),
            _ => BTreeSet::new(),
        };
        let (events, changed) = self.overlays.observe(
            &self.cfg,
            std::time::Instant::now(),
            &authorised,
            &self.windows.expired(),
        );
        // Logged when emitted (E9).
        for e in events {
            self.pending_events.push(e);
            self.status_dirty = true;
            // FR-ROUTE-10: the sockets that skip a derived overlay.
            self.sockets_due = true;
        }
        if changed {
            self.status_dirty = true;
        }
    }

    /// Hands the WireGuard reads due to their lane (design note 9 D3).
    fn dispatch_wireguard(&mut self) {
        let jobs = self.overlays.jobs(std::time::Instant::now(), || {
            self.seq += 1;
            self.seq
        });
        for job in jobs {
            match self.lanes.wireguard(job.clone()) {
                Ok(()) => {}
                Err(Lost::Full) => {
                    self.overlays.unsent(&job);
                    self.dirty = true;
                }
                Err(Lost::Closed) => self.lost(),
            }
        }
    }

    /// Hands the nftables step to its lane: the elements of the runtime sets
    /// as their own transaction when only they differ from the applied
    /// table, the whole table otherwise and for every repair (FR-FW-5,
    /// FR-REC-2, design note 7 D3).
    fn dispatch_nft(&mut self, table: Arc<nft::Table>, configured: BTreeSet<Assignment>, overrun_ready: bool) {
        let applied = self.nft_applied.as_ref().map(|(t, _)| Arc::clone(t));
        // While the objects are withheld, the next step is a whole
        // replacement, whatever an inspection found meanwhile (Fable
        // PK11A-F39).
        let withheld = self.offload.withheld.is_some();
        let repair = self.nft_missing || overrun_ready || withheld;
        // The core's elements and the offload objects both differ (as97:
        // an overlay's device appearing changes the transport selectors
        // while its rescan withholds the objects): the core's elements
        // first, the objects as installed, and the objects alone next, so
        // that neither replaces the table (Codex PK11B-T81) and the kill
        // switch and routing never wait for offload (an overlay's rules
        // wait for its selector's element).
        if !repair
            && let Some(applied) = &applied
            && !same_table(applied, &table)
        {
            // `same_except_offload`, with the tables without the objects
            // built once.
            let (a, t) = (applied.without_offload(), table.without_offload());
            let core_same = a.same_structure(&t);
            let except = core_same && a.drifted_sets(&t).is_empty();
            if !except && core_same && !applied.same_structure(&table) {
                let core = Arc::new(applied.with_elements_of(&table));
                if let c @ nft::Change::Elements(..) = nft::Change::between(Some(applied), &core, false) {
                    debug!("the core's elements and the offload objects changed: the elements first");
                    self.send_nft(c, core, configured, None);
                    return;
                }
            }
            if except && let Some(alone) = self.offload_alone(applied, &table) {
                if let Some((change, to)) = alone {
                    self.send_nft(change, to, configured, Some(Cause::Link));
                }
                return;
            }
        }
        let change = nft::Change::between(applied.as_deref(), &table, repair);
        self.send_nft(change, table, configured, None);
    }

    /// A change of the offload objects alone failed with no verified
    /// outcome (Codex PK11B-T91, T92): the inventory is unknown, and so is
    /// what the kernel holds (objects committed while the record lacks
    /// them, which a suspension meanwhile would never remove): the table is
    /// replaced whatever the planner wants then, counted as the failed
    /// retirement's retry when it carries the objects.
    fn offload_inventory_lost(&mut self, flight: &NftFlight) {
        if flight.offload_only {
            let rt = &mut self.offload;
            rt.installed = None;
            rt.retry_by_replacement = rt.retry.is_some();
            if !self.held_table {
                self.nft_missing = true;
            }
        }
    }

    /// `offload_change` with the table it leaves applied: `applied` for
    /// the removal, else `desired`; `Some(None)` while a removal that
    /// failed waits for its backoff (Codex PK11B-T89), nothing else
    /// differing meanwhile.
    fn offload_alone(
        &self,
        applied: &Arc<nft::Table>,
        desired: &Arc<nft::Table>,
    ) -> Option<Option<(nft::Change, Arc<nft::Table>)>> {
        Some(match self.offload_change(applied, desired)? {
            nft::Change::RemoveOffload if self.backing_off(OFFLOAD_REMOVAL_ATTEMPT) => None,
            nft::Change::RemoveOffload => Some((nft::Change::RemoveOffload, Arc::clone(applied))),
            c => Some((c, Arc::clone(desired))),
        })
    }

    /// The change for a difference of the offload objects alone from the
    /// table `applied` to `desired` (FR-OFL-7; Codex PK11B-T81..T85, as97):
    /// their removal by name when `desired` has none, or `desired`'s
    /// objects over the inventory of those installed; either keeps the
    /// rest of the table, the kill switch's records and every counter. A
    /// whole replacement (`None`) before the start's first one, while a
    /// previous run's objects are left, while the objects are withheld
    /// (FR-OFL-9's probe), and when the inventory is unknown.
    fn offload_change(&self, applied: &Arc<nft::Table>, desired: &Arc<nft::Table>) -> Option<nft::Change> {
        let rt = &self.offload;
        if !rt.started || rt.left_at_start || rt.withheld.is_some() {
            return None;
        }
        if desired.flowtable.is_none() {
            return (applied.flowtable.is_some() && rt.may_hold).then_some(nft::Change::RemoveOffload);
        }
        Some(nft::Change::Offload {
            from: Arc::clone(rt.installed.as_ref()?),
            to: Arc::clone(desired),
            held: rt.may_hold,
        })
    }

    /// Queues `change` (to `table`, holding `configured`) on the nftables
    /// lane. A replacement carrying the offload objects counts as a
    /// retirement covering the events pending now (FR-OFL-2), whose
    /// handlers name their causes; with none pending, the start's first is
    /// `startup` (CG-F6), a later one `otherwise` or a configuration change
    /// (`config`). One without the objects needs none. A change carrying
    /// the objects while the kernel may hold old ones is applied in two
    /// phases (FR-OFL-5 as amended): the startup's first replacement over
    /// leftovers included (Fable PK11B-F-T3), not one over nothing.
    fn send_nft(
        &mut self,
        change: nft::Change,
        table: Arc<nft::Table>,
        configured: BTreeSet<Assignment>,
        otherwise: Option<Cause>,
    ) {
        let replace = matches!(change, nft::Change::Replace(_));
        let retire = matches!(change, nft::Change::Retire(_));
        let removal = matches!(change, nft::Change::RemoveOffload);
        let elements = matches!(change, nft::Change::Elements(..));
        let offload_only = matches!(change, nft::Change::Offload { .. });
        let objects = retire || offload_only || (replace && table.flowtable.is_some());
        let forwarded_elements = match &change {
            // Window sets concern router-originated traffic only.
            nft::Change::Elements(t, sets) if sets.iter().any(|(n, _)| !nft::window_set(n)) => {
                let forwarded = t.forwarded_sets();
                sets.iter().any(|(name, _)| forwarded.contains(name))
            }
            _ => false,
        };
        // On a kernel whose flush is conditional, a flowtable deleted
        // without a barrier after it may still be under destruction: the
        // next change carrying the objects runs in two phases with the
        // barrier, even when nothing old remains in the table (Codex
        // PK11B-T16).
        let rt = &self.offload;
        let conditional = rt
            .kernel
            .as_ref()
            .is_none_or(crate::offload::kernel::Release::conditional_flush);
        let phases = if change.carries_offload()
            && (rt.may_hold || rt.unfenced)
            && !(retire && crate::test_hooks::single_phase())
        {
            worker::Phases::Two { barrier: conditional }
        } else {
            worker::Phases::One
        };
        // What this change can delete: the offload objects by name, or a
        // flowtable the kernel may hold (replaced or retired).
        let deletes = removal || ((replace || retire || offload_only) && self.offload.may_hold);
        let phased = phases != worker::Phases::One;
        let seq = self.next_seq();
        let job = NftJob::Apply {
            seq,
            nft: self.cfg.firewall.nft_path.clone(),
            change,
            phases,
        };
        match self.lanes.nft(job) {
            Ok(()) => {
                // A retirement in one transaction keeps the listing; between
                // two phases the table lacks the objects (Codex PK11B-T6).
                if !retire || phased {
                    self.nft_dispatched += 1;
                }
                if replace {
                    self.replacements_dispatched += 1;
                }
                if offload_only {
                    self.offload_changes_dispatched += 1;
                }
                if replace && self.overrun_due {
                    self.overrun_attempt = Some(Instant::now());
                }
                let mut retirement = false;
                let rt = &mut self.offload;
                rt.unfenced |= conditional && deletes;
                rt.may_hold |= objects;
                // The evidence sets are re-created or deleted: the
                // occupancy sampled before no longer holds.
                if !elements {
                    rt.sets_changes += 1;
                    rt.sample = None;
                }
                if retire {
                    retirement = rt.retire.dispatched_retire().is_some();
                } else if objects {
                    rt.retire.dispatched_replace(match otherwise {
                        _ if !rt.started => Cause::Startup,
                        Some(c) => c,
                        None => Cause::Config,
                    });
                    retirement = true;
                }
                if retirement {
                    rt.storm.began(std::time::Instant::now());
                }
                // A replacement without the objects discharges the
                // pending events at its verified success, not at its
                // dispatch (security review 11a 3b1, M2).
                if retirement {
                    debug!(replace, phased, offload_only, "offload retirement begins");
                }
                self.nft_flight = Some(NftFlight {
                    seq,
                    table,
                    configured,
                    replace,
                    changes: self.table_changes,
                    overruns: self.overruns,
                    retirement,
                    forwarded_elements,
                    after_reload: self.offload_reload,
                    epoch: self.offload.epoch,
                    removal,
                    phased,
                    offload_only,
                })
            }
            Err(Lost::Full) => self.dirty = true,
            Err(Lost::Closed) => self.lost(),
        }
    }

    /// Offload's plan from the view (design note 11 D3, D7): each
    /// configured interface's eligibility under the generator's names
    /// (Fable PK11A-F17), the objects the table carries (none while
    /// inactive or suspended as a whole), the state's transition reported
    /// once (`offload_changed`, damped by package 13). A difference of the
    /// offload objects alone is replaced at once, before any unrelated
    /// barrier of the pass (FR-OFL-7, Codex PK11-D3).
    fn offload_plan(&mut self) {
        // A hold of the table's repairs suspends offload: PolyWAN cannot
        // vouch for a table it does not repair (security review 11a 3b1,
        // M2); its objects are removed by name (`dispatch_removal`).
        self.offload_reason(Code::OwnershipConflict, self.held_table);
        // D11 (owner, 2026-11-02): more than 60 retirements begun within
        // 30 s, until 60 s pass with at most 6; only while offload can run.
        // Inactive offload forgets its counts, and with them the wake at
        // a storm's end (Codex PK11B-T71).
        let rt = &mut self.offload;
        let storm = if crate::offload::inactive(&self.cfg, rt.kernel.as_ref()).is_some() {
            rt.storm = crate::offload::storm::Storm::default();
            false
        } else {
            rt.storm.evaluate(std::time::Instant::now())
        };
        self.offload_reason(Code::OffloadRetirementStorm, storm);
        // The generator's names (`TableInputs::snapshot`).
        let names = nft::Snapshot::of(&self.cfg, &self.identification);
        let configured = crate::offload::Runtime::ppp_configured(&names, &self.system.links);
        self.request_offload_read(&configured);
        // Withheld objects leave the table at once, whatever the plan waits
        // for below (Codex PK11A-R48).
        if self.offload.withheld.is_some() && self.nft_inputs.offload.is_some() {
            self.nft_inputs.offload = None;
            self.nft_table = nft_table(&self.cfg, &self.nft_inputs);
        }
        let rt = &mut self.offload;
        // The plan waits for the first read of the system's inputs and for
        // a new PPP device's (IMPL-4: read off the State's thread), so that
        // no transient reason is reported meanwhile; never behind a read
        // that outlived its deadline (security review 11a 3c, L2): a device
        // it cannot answer for is unidentified.
        if rt.read_pending(&configured) && !rt.read_flight.as_ref().is_some_and(|f| f.answered) {
            return;
        }
        let nm = self.managers.network_manager.as_ref().and_then(|n| n.ppp.as_ref());
        let ppp = self.offload.ppp_identities(&configured, nm);
        // An identification that changed changes the devices below the
        // configured PPP devices: other programs' flowtables are compared
        // with them at once, not at the next full reconciliation (FR-CT-2,
        // night decision 26; Fable PK11C9-F1).
        if self.offload.log_ppp_identities(&ppp) {
            self.inspect_nft(false);
        }
        let rt = &mut self.offload;
        let sessions = rt.pppoe_sessions.clone();
        let inputs = crate::offload::eligible::Inputs {
            links: &self.system.links,
            ppp: &ppp,
            pppoe_devices: &sessions,
            bridge_vlans: &self.system.bridge_vlans,
        };
        // No acceleration before the neighbour cache is seeded: a client
        // that moved before the first dump would never retire (Codex
        // PK11A-R19); the plan is computed meanwhile (Fable PK11A-F30), the
        // state reported once the dump completed or failed (R28).
        let pending =
            (!rt.neigh_synced && !self.neigh_resync) || rt.scanned.is_none() || !rt.tc_synced || !rt.xfrm_ready;
        let (mut objects, transition) = rt.objects(&self.cfg, &names, &inputs, pending);
        // The scanner's verdict holds for the scope it was given: a new
        // interface, eligibility or overlay mark is inspected before
        // offload admits on it (Codex PK11B-T46).
        let field = self.cfg.routing.fwmark_mask.mask();
        let marks: Vec<u32> = self.overlays.own_marks(field).into_iter().map(|(_, v, _)| v).collect();
        let scope = crate::offload::scan_scope(&names, rt.plan.as_ref(), &self.system.links, marks, field);
        let rescan = objects.is_some() && rt.scanned.as_ref().is_some_and(|s| *s != scope);
        if rescan {
            objects = None;
            self.inspect_nft(false);
        }
        // The traffic-control reading covers the devices this pass may
        // admit on before its objects are taken (Codex PK11B-T60): a new
        // or recreated device is read first.
        let (can_run, watched) = self.offload_watched();
        self.tc_follow(can_run, watched);
        if !self.offload.tc_synced {
            objects = None;
        }
        if let Some(t) = transition {
            // Logged once damped (FR-EV-4).
            self.pending_events.push(
                NewEvent::new(
                    EventBody::OffloadChanged {
                        old: t.old,
                        new: Some(t.new),
                        changes: None,
                    },
                    t.summary,
                )
                .object(Object::new(ObjectKind::Offload, "offload")),
            );
            self.status_dirty = true;
        }
        if objects != self.nft_inputs.offload {
            self.nft_inputs.offload = objects;
            self.nft_table = nft_table(&self.cfg, &self.nft_inputs);
        }
        self.neigh_follow();
        // Every pass, not only when the objects change: a difference that
        // met an application in flight is replaced once it completes
        // (Codex PK11A-R10).
        let alone = self
            .nft_applied
            .as_ref()
            .is_some_and(|(t, _)| !same_table(t, &self.nft_table) && t.same_except_offload(&self.nft_table));
        if self.cfg.firewall.mode == FirewallMode::Managed
            && self.phase != reconcile::Phase::Installing
            && self.nft_lane_free()
            && alone
            && !self.nft_missing
            && !self.overrun_due
            && !self.held_table
            && !self.backing_off(NFT_ATTEMPT)
        {
            let Some((applied, configured)) = self.nft_applied.clone() else {
                return;
            };
            let table = Arc::clone(&self.nft_table);
            // An offload-only difference: a device of a stack, or a
            // suspension's end (Fable PK11A-F24). Only the objects change,
            // unless the table must be replaced (Codex PK11B-T81).
            let (change, table) = match self.offload_alone(&applied, &table) {
                Some(Some(send)) => send,
                Some(None) => return,
                None => (nft::Change::Replace(Arc::clone(&table)), table),
            };
            debug!(
                replace = matches!(change, nft::Change::Replace(_)),
                "offload objects changed alone: applied at once"
            );
            self.send_nft(change, table, configured, Some(Cause::Link));
        }
    }

    /// Reads offload's inputs from the system when due, or when the plan
    /// waits for them (`configured`: the configured PPP devices), one read
    /// at a time.
    fn request_offload_read(&mut self, configured: &BTreeSet<crate::offload::PppDevice>) {
        let rt = &self.offload;
        if rt.read_flight.is_some() || !(rt.read_due || rt.read_pending(configured)) {
            return;
        }
        let ether = self
            .system
            .links
            .values()
            .filter(|l| l.stack.ether)
            .map(|l| l.name.clone())
            .collect();
        let seq = self.next_seq();
        let rt = &mut self.offload;
        rt.read_due = false;
        rt.read_flight = Some(crate::offload::ReadFlight {
            seq,
            asked: configured.clone(),
            answered: false,
        });
        self.lanes
            .offload_read(seq, configured.clone(), ether, rt.ppp_clock.clone(), rt.kernel.clone());
    }

    /// A read of offload's inputs answered: with its result, or, when it
    /// panicked or outlived its deadline, with the PPP devices it was for
    /// unidentified until the next read (Codex PK11A-R38). A result that
    /// comes after such an answer is stale: another read follows.
    fn offload_read(&mut self, seq: u64, read: Option<Box<crate::offload::Read>>, ended: bool) {
        let rt = &mut self.offload;
        let Some(flight) = rt.read_flight.as_mut().filter(|f| f.seq == seq) else {
            return;
        };
        let answered = std::mem::replace(&mut flight.answered, true);
        let asked = flight.asked.clone();
        if ended {
            rt.read_flight = None;
        }
        match read {
            Some(r) if !answered => {
                let udp_timeouts = r.udp_timeouts;
                rt.pfkey = r.pfkey;
                rt.take_read(*r);
                self.offload_udp_timeouts(udp_timeouts);
                self.offload_ipsec_unfollowed();
            }
            Some(_) => rt.read_due = true,
            None if answered => {}
            None => {
                warn!(
                    "reading offload's inputs {}: its PPP devices stay unidentified until the next reading",
                    if ended { "failed" } else { "takes longer than 10 s" }
                );
                rt.read_failed(asked);
            }
        }
        // Every answer replans: a plan waiting for a new PPP device stops
        // waiting once the read passed its deadline, and a read owed starts
        // once this one ended (Codex PK11A-R43).
        self.dirty = true;
    }

    /// An event that requires a retirement (FR-OFL-5): scheduled while the
    /// objects are installed or being installed.
    fn offload_event(&mut self, cause: Cause) {
        let installed = self.nft_tables().any(|t| t.flowtable.is_some());
        let rt = &mut self.offload;
        // A batch is counted by its first event's cause: the others
        // only here.
        if installed {
            debug!("offload retirement event: cause {}", cause.as_str());
        }
        let now = std::time::Instant::now();
        rt.retire.event(cause, now, installed);
        // While the objects are out, the retirements this event would
        // have begun keep the storm's count (D11).
        if !installed {
            rt.storm.uninstalled_event(now);
        }
    }

    /// Night decision 22 (FR-OFL-5, FR-OFL-7): on a kernel before 6.14, the
    /// UDP stream timeout less than 60 s above the flowtable's UDP timeout
    /// is `offload_udp_timeout` (it suspends with `"auto"` only). No
    /// notification exists: `values` are read with offload's other inputs,
    /// at startup and at each full reconciliation.
    fn offload_udp_timeouts(&mut self, values: Option<(u64, u64)>) {
        let rt = &mut self.offload;
        let short = values.is_some_and(crate::offload::udp_timeouts_short);
        if rt.udp_timeouts != values {
            if let Some((stream, flowtable)) = values.filter(|_| short) {
                warn!(
                    "{} UDP stream timeout {stream} s, offload's UDP timeout {flowtable} s: restore the defaults or keep the first at least {} s above the second",
                    Code::OffloadUdpTimeout.as_str(),
                    crate::offload::UDP_TIMEOUT_MARGIN
                );
            }
            rt.udp_timeouts = values;
            self.status_dirty = true;
        }
        self.offload_reason(Code::OffloadUdpTimeout, short);
    }

    /// Sets or clears a reason of offload as a whole (FR-OFL-7, FR-OFL-9);
    /// the next pass replans.
    fn offload_reason(&mut self, code: Code, present: bool) {
        let rt = &mut self.offload;
        let reason = crate::offload::state::Reason::global(code);
        if rt.state.reasons().contains_key(&reason) == present {
            return;
        }
        let since = events::now_rfc3339();
        rt.state.set(reason, present, &since);
        self.dirty = true;
    }

    /// Dispatches the retirement whose batch is due (FR-OFL-5, design note
    /// 11 D5): only with nothing in flight on the nftables lane and the
    /// installed table known (security L3 of 11a-3a: never on a table a
    /// repair must replace), on the objects of the table applied. A
    /// structural change that is pending replaces the whole table instead,
    /// which retires and covers the batch; without installed objects there
    /// is nothing to retire.
    fn dispatch_retirement(&mut self) {
        if self.dispatch_removal() {
            return;
        }
        let now = std::time::Instant::now();
        let rt = &mut self.offload;
        let installed = self.nft_applied.as_ref().is_some_and(|(t, _)| t.flowtable.is_some());
        if !rt.retire.due(now) {
            return;
        }
        if !installed || self.cfg.firewall.mode != FirewallMode::Managed {
            rt.retire.clear_pending();
            return;
        }
        if self.retirement_waits() {
            return;
        }
        let Some((applied, configured)) = self.nft_applied.clone() else {
            return;
        };
        self.send_nft(nft::Change::Retire(Arc::clone(&applied)), applied, configured, None);
    }

    /// Removes the offload objects by their fixed names when they must go
    /// and neither a retirement nor a replacement can remove them now
    /// (FR-OFL-9, security review 11a 3b1 M2): while the kernel may hold
    /// them, a due batch or an unwanted object set (a suspension) that a
    /// held table, a failing replacement's backoff or the spacing after
    /// lost nftables notifications holds back; a hold of the table's
    /// repairs itself (PolyWAN cannot vouch for a table it does not
    /// repair); a replacement whose read-back did not verify their
    /// absence; and a failed removal, under its own backoff. Only with the
    /// nftables lane free. Returns whether it dispatched one.
    fn dispatch_removal(&mut self) -> bool {
        if !self.offload.may_hold
            || self.cfg.firewall.mode != FirewallMode::Managed
            || !self.nft_lane_free()
            || self.backing_off(OFFLOAD_REMOVAL_ATTEMPT)
        {
            return false;
        }
        let now = Instant::now();
        let blocked = self.held_table
            || self.backing_off(NFT_ATTEMPT)
            || (self.overrun_due && self.overrun_next().is_some_and(|w| now < w));
        let unwanted = self.nft_table.flowtable.is_none() || self.held_table;
        let rt = &self.offload;
        let owed =
            rt.removal_owed || rt.removal_failed || (blocked && (unwanted || rt.retire.due(std::time::Instant::now())));
        if !owed {
            return false;
        }
        info!("the offload objects are removed by name: a retirement or replacement cannot remove them now");
        let (table, configured) = self
            .nft_applied
            .clone()
            .unwrap_or_else(|| (Arc::clone(&self.nft_table), BTreeSet::new()));
        self.send_nft(nft::Change::RemoveOffload, table, configured, None);
        self.nft_flight.is_some()
    }

    /// Nothing is left to remove of the offload objects (FR-OFL-9): their
    /// absence verified by a read-back (`absent`; the scheduler's pending
    /// events then need no retirement), or a replacement carrying them.
    fn offload_removal_settled(&mut self, absent: bool) {
        let rt = &mut self.offload;
        if absent {
            rt.may_hold = false;
            rt.retire.clear_pending();
            // Nothing left to retry (Codex PK11A-R47).
            rt.retry = None;
            rt.retry_by_replacement = false;
        }
        // The failure's backoff ends with it, else `apply_failed` would
        // stay (Fable PK11A-F33).
        self.backoffs.remove(OFFLOAD_REMOVAL_ATTEMPT);
        rt.removal_owed = false;
        rt.left_at_start = false;
        if std::mem::take(&mut rt.removal_failed) {
            self.status_dirty = true;
        }
    }

    /// The removal by fixed names completed (FR-OFL-9): verified when the
    /// table read back holds no flowtable of PolyWAN's, whatever the
    /// transaction's outcome (`ENOENT` when nothing was installed). The
    /// table record then loses the objects, with the listing read back, so
    /// that the next comparison sees no third party's change and the next
    /// replacement carrying them re-creates them; a failure is
    /// `offload_removal_failed`, retried under FR-REC-5.
    fn offload_removed(
        &mut self,
        flight: &NftFlight,
        result: std::result::Result<(), String>,
        listing: Option<std::result::Result<Option<nftctl::Listing>, String>>,
    ) {
        let rt = &mut self.offload;
        rt.removal_owed = false;
        let verified = match &listing {
            Some(Ok(l)) => l.as_ref().is_none_or(|l| !l.holds_flowtable()),
            _ => false,
        };
        if verified {
            self.offload_removal_settled(true);
            info!("offload objects removed");
            if result.is_ok() && !self.nft_missing && self.table_changes == flight.changes {
                if let Some((t, a)) = self.nft_applied.take() {
                    self.nft_applied = Some((Arc::new(t.without_offload()), a));
                }
                self.nft_listing = listing.and_then(std::result::Result::ok).flatten();
            } else if !self.held_table {
                self.nft_missing = true;
            }
            return;
        }
        rt.removal_failed = true;
        // A committed removal leaves the record behind the kernel.
        if result.is_ok() && !self.held_table {
            self.nft_missing = true;
        }
        let error = match (result, listing) {
            (Err(e), _) => e,
            (Ok(()), Some(Err(e))) => format!("reading the table back: {e}"),
            (Ok(()), _) => format!("flowtable {} is still in table inet {}", nft::FLOWTABLE, nft::TABLE),
        };
        error!("offload removal failed: guarantees unavailable: {error}");
        self.status_dirty = true;
        self.failed(
            Failure::new("remove the offload objects", FailureKind::Nftables, error),
            OFFLOAD_REMOVAL_ATTEMPT.to_owned(),
        );
    }

    /// Whether a due retirement waits: for the change in flight on the
    /// nftables lane, whose completion wakes the State; or for the
    /// replacement a repair requires (the installed table unknown), which
    /// retires and covers the batch. A structural change still pending
    /// does not hold it: the retirement re-creates the installed table's
    /// objects, valid whatever the desired table became, and the
    /// replacement that follows retires again (Codex PK11A-R11).
    fn retirement_waits(&self) -> bool {
        !self.nft_lane_free() || self.nft_missing || self.overrun_due || self.held_table
    }

    /// Nothing in flight on the nftables lane: no change, no `nft` child
    /// whose retirement is pending (PK7-D27).
    fn nft_lane_free(&self) -> bool {
        self.nft_flight.is_none() && !nftctl::retiring()
    }

    /// The applied-routing snapshot (design note 7 D7): the one entry
    /// point of the packages that decide on what is installed (9, 10, 12;
    /// CG-F3). It settles while a batch, an nftables change or a
    /// retirement is outstanding, while an outcome is uncertain (a
    /// confirming read, rule or own-table re-reads owed or in flight, a
    /// resynchronisation), and while a lost notification's replacement is
    /// owed (IMPL-4, `applied::Outstanding`). The windows are those of the
    /// table applied, only while nothing says it is not the one installed
    /// (CG-R12).
    fn applied_routing(&self) -> applied::Routing {
        let tables = self.layout.tables();
        let own = |s: &BTreeSet<(Family, u32)>| s.iter().any(|(_, t)| tables.contains(t));
        let outstanding = applied::Outstanding {
            batch: self.batch_flight.is_some(),
            // A retirement changes nothing installed routing relies on
            // (Fable PK11A-F26).
            nft_change: self.nft_flight.as_ref().is_some_and(|f| !f.retire_only()),
            retirement: nftctl::retiring(),
            overrun: self.overrun_due,
            confirmation: !self.confirm.is_empty(),
            rule_reads: self.rules_reread.is_some() || self.rules_flight.is_some(),
            own_rereads: own(&self.reread) || self.reread_flight.as_ref().is_some_and(own),
            resync: self.resync_flight,
            nft_missing: self.nft_missing,
            held_table: self.held_table,
        };
        let table = self.nft_applied.as_ref().map(|(t, _)| &**t);
        applied::routing(&self.system, self.layout, self.protocol, outstanding, table, now_ms())
    }

    /// A pass found nothing left to do: the relinquished settings go back
    /// (§4.6, FR-REC-3, FR-REC-9 step 5), then the generation counts as
    /// applied, the repairs are reported and the installation phase
    /// advances.
    fn nothing_to_do(&mut self) {
        if std::mem::take(&mut self.offload.failed_check) {
            for code in OWN_FAILURES {
                if self
                    .offload
                    .state
                    .reasons()
                    .contains_key(&crate::offload::state::Reason::global(code))
                {
                    info!(
                        "a full reconciliation found the table consistent: {} ends",
                        code.as_str()
                    );
                }
                self.offload_reason(code, false);
            }
        }
        // Routing and nftables no longer rely on them: the settings a
        // reload relinquished go back last, after the settings that take
        // their place (an ARP scope's, applied at the pass's start).
        let keys = sysctl::relinquished(&self.manifest, &self.cfg, &self.identification, |m| {
            self.last_name(m).map(str::to_owned)
        });
        if !keys.is_empty() {
            if self.backing_off(RELINQUISH_ATTEMPT) || !self.sysctls_pending.is_empty() {
                return;
            }
            let seq = self.next_seq();
            match self.lanes.persist(PersistJob::Relinquish { seq, keys }) {
                Ok(()) => self.relinquish = Some(seq),
                Err(Lost::Full) => self.dirty = true,
                Err(Lost::Closed) => self.lost(),
            }
            return;
        }
        // FR-REC-8: a partial state's repair, or an external-mode cold
        // installation, is complete: active operation.
        if self.phase != reconcile::Phase::Active
            && (self.phase == reconcile::Phase::Repairing || self.cfg.firewall.mode == FirewallMode::External)
        {
            info!(phase = ?self.phase, "installation complete: active operation");
            self.phase = reconcile::Phase::Active;
            self.dirty = true;
            return;
        }
        if self.sysctls_pending.is_empty() {
            self.applied_generation = self.desired_generation;
            // FR-OFL-5: a reload (the kill switch's enablement included)
            // retires once its generation is applied.
            if std::mem::take(&mut self.offload_reload) {
                self.offload_event(Cause::Config);
            }
            if self
                .applied_rules
                .as_ref()
                .is_none_or(|(g, _)| *g != self.applied_generation)
                && let Some((d, ..)) = &self.last_desired
            {
                self.applied_rules = Some((self.applied_generation, d.rules.clone()));
            }
        }
        if !self.transition_guarded() {
            self.condition(Code::PolicyTransition, Object::daemon(), None);
        }
        // FR-KS-8: repaired (the kill switch's artifacts are never held).
        if !self.nft_missing {
            self.condition(Code::KillSwitchCompromised, Object::daemon(), None);
        }
        // FR-COEX-3: a repair is reported once it completed, not while
        // FR-COEX-4 holds it (PK7-F12).
        let (done, held): (Vec<_>, Vec<_>) = std::mem::take(&mut self.repairs)
            .into_iter()
            .partition(|(k, _)| !self.held(*k));
        self.repairs = held;
        for (kind, removed) in done {
            let artifact = removed.artifact();
            crate::metrics::Totals::count(&mut self.totals().repairs, kind);
            self.pending_events.push(
                NewEvent::new(
                    EventBody::ArtifactRepaired {
                        kind,
                        artifact: artifact.clone(),
                    },
                    format!("PolyWAN's {artifact}, removed or changed by a third party, restored"),
                )
                .object(Object::new(ObjectKind::Artifact, kind.as_str())),
            );
        }
        if self.applied_ops > 0 {
            info!(
                operations = std::mem::take(&mut self.applied_ops),
                generation = self.applied_generation,
                "applied"
            );
        }
        self.attempted = true;
        self.applied();
    }

    /// The Reconciler executed a batch (design note 7 D8): what succeeded
    /// leaves its backoff, each failure is reported and backs off; the view
    /// already shows the outcome (the observation fence).
    fn executed(&mut self, done: reconcile::Executed) {
        if self.batch_flight.take_if(|s| *s == done.seq).is_none() {
            return;
        }
        debug!(
            succeeded = done.succeeded.len(),
            failed = done.failures.len(),
            "batch executed"
        );
        self.dirty = true;
        // FR-OFL-5: PolyWAN's own route and rule changes retire at the
        // batch's completion, never at its dispatch, so that no connection
        // is admitted again against a route being replaced; a failure may
        // have changed them too.
        if !done.succeeded.is_empty() || !done.failures.is_empty() {
            self.offload_event(Cause::Routing);
        }
        self.applied_ops += done.succeeded.len();
        for op in &done.succeeded {
            if !self.backoffs.is_empty() {
                self.backoffs.remove(&op_key(op));
            }
            // FR-REC-3: the log records the transition guard's installation
            // and removal.
            match op {
                Op::AddRule(r) if r.kind == RuleKind::TransitionGuard => {
                    info!(family = %r.family, "transition guard installed: local policy rules are being replaced");
                }
                Op::DeleteRule(o) if self.layout.kind(o.priority) == Some(RuleKind::TransitionGuard) => {
                    info!(family = %o.family, "transition guard removed: local policy rules are consistent");
                    if !self.transition_guarded() {
                        self.condition(Code::PolicyTransition, Object::daemon(), None);
                    }
                }
                _ => {}
            }
        }
        // PK7-D17: what the kernel answered as already done changed nothing
        // and was not notified; PK7-D19: a failed route may still have
        // changed its table, and an operation without an answer may have
        // been done or not. The view is read again for each before the next
        // pass (IMPL-4).
        let mut confirm = BTreeSet::new();
        let mut deleted_rules = Vec::new();
        let mut rules = false;
        for op in done.satisfied {
            if !self.backoffs.is_empty() {
                self.backoffs.remove(&op_key(&op));
            }
            match op {
                Op::ReplaceRoute(r) => {
                    confirm.insert((r.family, r.table));
                }
                Op::DeleteRoute {
                    key: (family, table, _),
                    ..
                } => {
                    confirm.insert((family, table));
                }
                Op::DeleteRule(o) => {
                    rules = true;
                    deleted_rules.push(o);
                }
                Op::AddRule(_) => rules = true,
                Op::ApplyNft => {}
            }
        }
        let failed = !done.failures.is_empty();
        for (op, f) in done.failures {
            confirm.extend(f.route);
            if f.uncertain {
                match &op {
                    Op::DeleteRoute {
                        key: (family, table, _),
                        ..
                    } => {
                        confirm.insert((*family, *table));
                    }
                    // Its absence is confirmed too: the rules' read
                    // removes it from the view unless it shows it.
                    Op::DeleteRule(o) => {
                        rules = true;
                        deleted_rules.push(o.clone());
                    }
                    Op::AddRule(_) => rules = true,
                    Op::ReplaceRoute(_) | Op::ApplyNft => {}
                }
            }
            self.failed(f, op_key(&op));
        }
        if rules {
            self.rules_reread.get_or_insert_default().extend(deleted_rules);
        }
        self.reread.extend(&confirm);
        self.confirm.extend(confirm);
        // FR-REC-3: a failure keeps the guard until the rules are
        // consistent again, with reason `policy_transition`.
        if failed && self.transition_guarded() {
            self.condition(
                Code::PolicyTransition,
                Object::daemon(),
                Some((
                    "local policy rules are incomplete after a failed step: the transition guard rejects the host's own traffic that falls through them".to_owned(),
                    "Check the failed rule operation in the log (journalctl -u polywan) and correct its cause; PolyWAN retries it and removes the guard once the local policy rules are consistent. Why: while local policy rules are being replaced, an unreachable rule after them keeps the host's own connections from being routed by an incomplete set; a failed step keeps it in place.".to_owned(),
                )),
            );
        }
    }

    /// Whether the transition guard (B + 468) is observed in a family.
    fn transition_guarded(&self) -> bool {
        reconcile::observed_rules(&self.system, self.layout, self.protocol)
            .iter()
            .any(|o| self.layout.kind(o.priority) == Some(RuleKind::TransitionGuard))
    }

    /// The nftables lane applied a transaction, or failed to (FR-REC-5).
    fn nft_applied(
        &mut self,
        seq: u64,
        result: std::result::Result<(), String>,
        listing: Option<std::result::Result<Option<nftctl::Listing>, String>>,
        removed: bool,
        fenced: bool,
    ) {
        let Some(flight) = self.nft_flight.take_if(|f| f.seq == seq) else {
            return;
        };
        self.dirty = true;
        // The old flowtable's destruction is complete (Codex PK11B-T16).
        if fenced {
            self.offload.unfenced = false;
        }
        if flight.removal {
            self.offload_removed(&flight, result, listing);
            self.nft_settled();
            return;
        }
        // A change applied in two phases that failed with no flowtable left
        // (Codex PK11B-T5, T15: absence only when read back).
        if flight.phased
            && let Err(error) = &result
            && let Some(Ok(l)) = &listing
            && l.as_ref().is_none_or(|l| !l.holds_flowtable())
        {
            let error = error.clone();
            let listing = listing.and_then(std::result::Result::ok).flatten();
            self.phased_failure(flight, error, listing, removed);
            self.nft_settled();
            return;
        }
        // FR-OFL-9: a failed retirement, a replacement carrying the objects
        // included, is retried once at once, outside the backoff (a
        // retirement keeps the table record: it keeps the structure whether
        // it committed or not). A second failure of a retirement suspends
        // offload, and its removal follows (`dispatch_removal`); of a
        // replacement, the same table without the objects follows at once
        // (`withheld`), whose outcome tells whether the kernel refused the
        // objects or the table (owner, 2026-10-31; design note 11, security
        // M2 of 3a): the kill switch and routing never wait for offload.
        let ok = result.is_ok();
        let sequence = flight.sequence(&mut self.offload, ok);
        let crate::offload::Sequence {
            retry,
            withhold,
            suspend,
            probe,
        } = sequence;
        if flight.retirement {
            let rt = &mut self.offload;
            let cause = rt
                .retire
                .completed(ok, std::time::Instant::now(), std::time::SystemTime::now());
            rt.started |= ok && flight.replace;
            self.retire_yield = flight.retire_only();
            if ok && flight.replace && flight.after_reload {
                self.offload_reload = false;
            }
            let cause = cause.map_or("none", Cause::as_str);
            match ok {
                true => debug!(replace = flight.replace, "offload retirement completed: cause {cause}"),
                false => debug!(replace = flight.replace, "offload retirement failed: cause {cause}"),
            }
        }
        // The elements may have changed even when the transaction failed.
        if flight.forwarded_elements {
            self.offload_event(Cause::Routing);
        }
        let rt = &mut self.offload;
        // A committed replacement deletes the whole table first: what a
        // previous run left is gone, read back or not (Fable PK11A-F36).
        if flight.replace && result.is_ok() {
            rt.left_at_start = false;
        }
        // A replacement read back: carrying the objects, it leaves
        // nothing to remove; without them, their absence is verified
        // (FR-OFL-9), else their removal follows at once.
        let objects = flight.replace_with_objects();
        match &listing {
            Some(Ok(l))
                if flight.replace && result.is_ok() && (objects || l.as_ref().is_none_or(|l| !l.holds_flowtable())) =>
            {
                self.offload_removal_settled(!objects);
            }
            _ if flight.replace && result.is_ok() && !objects && rt.may_hold => {
                warn!("the replacement without the offload objects could not be verified: they are removed by name");
                rt.removal_owed = true;
            }
            _ => {}
        }
        let listing = listing.and_then(std::result::Result::ok).flatten();
        match result {
            Ok(()) => {
                let table = Arc::clone(&flight.table);
                self.nft_committed(&flight, table, listing);
            }
            Err(error) if retry || withhold => {
                match retry {
                    true => warn!("offload retirement failed, retried at once: {error}"),
                    false => {
                        warn!("the table with the offload objects failed again: applied at once without them: {error}")
                    }
                }
                // What the kernel holds after a failed replacement is
                // unknown, as below.
                self.nft_missing |= flight.replace;
                // After a failed change of the objects alone, which objects
                // the kernel holds is unknown (a wrapper may have committed
                // them and failed): the retry replaces the table, counted
                // as the retirement's retry (Codex PK11B-T91).
                self.offload_inventory_lost(&flight);
            }
            Err(error) => {
                if suspend {
                    // FR-OFL-9: the retry failed too.
                    error!(
                        "offload retirement failed again: offload suspended until a full reconciliation finds the table consistent"
                    );
                    self.offload_reason(Code::OffloadRetirementFailed, true);
                }
                // What the kernel holds is unknown (a transaction may have
                // committed before the failure): no longer the table
                // applied, until a replacement succeeds (CG-R15).
                self.nft_missing = true;
                self.offload_inventory_lost(&flight);
                let op = match flight.retire_only() {
                    true => "retire the offload objects".to_owned(),
                    false => Op::ApplyNft.to_string(),
                };
                self.failed(Failure::new(op, FailureKind::Nftables, error), NFT_ATTEMPT.to_owned())
            }
        }
        // Without the objects the table applied: the kernel refused them.
        if probe == Some(true) {
            error!(
                "the kernel refused the table with the offload objects and accepted it without them: offload suspended until the next full check"
            );
            self.offload_reason(Code::OffloadInstallFailed, true);
        }
        self.nft_settled();
    }

    /// The kernel holds `table`, applied by `flight`, whatever the
    /// configuration became meanwhile: the next pass compares against it.
    fn nft_committed(&mut self, flight: &NftFlight, table: Arc<nft::Table>, listing: Option<nftctl::Listing>) {
        if flight.replace {
            // A replacement resets the counters (FR-FW-7, FR-KS-6).
            self.forward_watch.restart();
            self.rejections.restart(table.counters.iter().map(|c| c.name.clone()));
            self.offload.failures.restart(table.counters.iter().map(|c| &c.name));
        }
        // A change of the objects alone keeps every counter and record; its
        // read-back is the new structural baseline once it shows the
        // flowtable (Codex PK11B-T85).
        let unverified = flight.offload_only && !listing.as_ref().is_some_and(nftctl::Listing::holds_flowtable);
        if flight.replace || (flight.offload_only && !unverified) {
            self.nft_listing = listing;
        }
        // The inventory of the objects the kernel holds (Codex PK11B-T82):
        // a replacement starts it again, a retirement or a change of the
        // objects adds to it.
        let rt = &mut self.offload;
        // The failure counters it declared start from zero (Codex
        // PK11B-T90): the inventory before it is the one it was
        // rendered over.
        if flight.offload_only {
            let before = rt
                .installed
                .as_deref()
                .map(|t| t.counters.as_slice())
                .unwrap_or_default();
            let declared: Vec<String> = table
                .counters
                .iter()
                .filter(|c| nft::offload_chain(&c.name) && !before.contains(c))
                .map(|c| c.name.clone())
                .collect();
            rt.failures.renew(&declared);
        }
        if flight.replace {
            rt.installed = table
                .flowtable
                .is_some()
                .then(|| Arc::new(table.offload_inventory(None)));
        } else if flight.retirement {
            rt.installed = Some(Arc::new(table.offload_inventory(rt.installed.as_deref())));
        }
        self.nft_applied = Some((table, flight.configured.clone()));
        // A third party's change during the application is repaired by
        // another one (design note 7 D10).
        self.nft_missing = self.table_changes != flight.changes;
        if unverified {
            warn!("the offload objects' change could not be verified by reading the table back: it is replaced");
            self.nft_missing = true;
        }
        // A replacement started after the last overrun pays it.
        if flight.replace && flight.overruns == self.overruns {
            self.overrun_due = false;
            self.offload_resync_check();
        }
        self.applied_ops += 1;
        self.backoffs.remove(NFT_ATTEMPT);
        // FR-REC-1 step 7 done: active operation.
        if self.phase == reconcile::Phase::Installing {
            info!("installation complete: active operation");
            self.phase = reconcile::Phase::Active;
        }
    }

    /// A change applied in two phases failed, and its read-back shows no
    /// flowtable (FR-OFL-9 as amended, Codex PK11B-T5, T15): nothing is
    /// accelerated or admitted any more, and nothing old remains. When its
    /// removal committed (`removed`) and nothing else changed the table, the
    /// kernel holds the table without the objects: a replacement's first
    /// phase, or the table applied after the retirement's removal, whose
    /// inert leftovers are allowed as after `remove-offload`; otherwise the
    /// table is replaced. The failure counts in FR-OFL-9's sequence as the
    /// change's own, and its retry is the next replacement carrying the
    /// objects (a second removal would fail with `ENOENT`): in one
    /// transaction since no old object remains in the table, or, on a kernel
    /// whose flush is conditional and with no barrier committed, in two
    /// with the barrier (`unfenced`, Codex PK11B-T16); a retirement's retry
    /// counts as the retirement (T17). When the retry already failed, a
    /// retirement suspends offload; a replacement whose table without the
    /// objects committed shows that the kernel refused the objects.
    fn phased_failure(&mut self, flight: NftFlight, error: String, listing: Option<nftctl::Listing>, removed: bool) {
        let sequence = flight.sequence(&mut self.offload, false);
        if flight.retirement {
            let cause = self
                .offload
                .retire
                .completed(false, std::time::Instant::now(), std::time::SystemTime::now());
            self.retire_yield = flight.retire_only();
            debug!(
                replace = flight.replace,
                "offload retirement failed after its removal: cause {}",
                cause.map_or("none", Cause::as_str)
            );
        }
        // Nothing left to remove in the table; the sequence's retry stays,
        // and a retirement's is the next replacement carrying the objects
        // (Codex PK11B-T17). On a kernel whose flush is conditional, the
        // barrier obligation stays until one commits (`unfenced`).
        let retry = self.offload.retry;
        self.offload_removal_settled(true);
        let rt = &mut self.offload;
        rt.retry = retry;
        rt.retry_by_replacement = sequence.retry && !flight.replace;
        let consistent = removed && !self.nft_missing && self.table_changes == flight.changes;
        if consistent {
            let without = Arc::new(flight.table.without_offload());
            // A replacement's first phase replaced the whole table: nothing
            // of the objects is left (`nft_committed` empties the
            // inventory). A retirement's left the inventory's chains and
            // sets inert.
            if flight.replace {
                self.nft_committed(&flight, without, listing);
            } else {
                self.nft_applied = Some((without, flight.configured.clone()));
                self.nft_listing = listing;
            }
        } else if !self.held_table {
            self.nft_missing = true;
        }
        let op = match flight.retire_only() {
            true => "retire the offload objects".to_owned(),
            false => Op::ApplyNft.to_string(),
        };
        if sequence.suspend {
            error!(
                "offload retirement failed again: offload suspended until a full reconciliation finds the table consistent"
            );
            self.offload_reason(Code::OffloadRetirementFailed, true);
            self.failed(Failure::new(op, FailureKind::Nftables, error), NFT_ATTEMPT.to_owned());
        } else if sequence.withhold && consistent {
            self.offload.withheld = None;
            error!(
                "the kernel refused the offload objects and accepted the table without them: offload suspended until the next full check: {error}"
            );
            self.offload_reason(Code::OffloadInstallFailed, true);
        } else if sequence.withhold {
            warn!("the table with the offload objects failed again: applied at once without them: {error}");
        } else {
            warn!("the offload objects could not be installed after the old ones' removal, retried at once: {error}");
        }
    }

    /// After any application, its outcome whatever, removals included
    /// (Codex PK11A-R40): the counters' reading that waited for a
    /// replacement (Fable PK11A-F22), and the inspection that waited for
    /// the application (design note 11 D5).
    fn nft_settled(&mut self) {
        if std::mem::take(&mut self.counters_after) {
            self.read_counters();
        }
        if std::mem::take(&mut self.inspect_again) {
            let full = std::mem::take(&mut self.inspection_full);
            self.inspect_nft(full);
        }
    }

    /// The persistence lane restored the relinquished settings (§4.6).
    fn relinquished(&mut self, seq: u64, result: std::result::Result<(), String>) {
        if self.relinquish.take_if(|s| *s == seq).is_none() {
            return;
        }
        self.dirty = true;
        match result {
            Ok(()) => {
                self.backoffs.remove(RELINQUISH_ATTEMPT);
            }
            Err(error) => self.failed(
                Failure::new("restore relinquished sysctls", FailureKind::Sysctl, error),
                RELINQUISH_ATTEMPT.to_owned(),
            ),
        }
    }

    fn applied(&mut self) {
        if self.sysctls_failed.is_empty() && self.backoffs.is_empty() && self.condition_active(Code::ApplyFailed) {
            info!("desired state fully applied");
            self.condition(Code::ApplyFailed, Object::daemon(), None);
        }
    }

    /// The `apply_failed` finding, naming the last failed step (FR-REC-5).
    fn apply_failed(&mut self, operation: &str) {
        self.condition(
            Code::ApplyFailed,
            Object::daemon(),
            Some((
                format!("PolyWAN could not apply part of its configuration: {operation} failed"),
                format!(
                    "Check the failed step and its error in the log (journalctl -u polywan) and correct its cause; PolyWAN retries it with a backoff of 1 s to 60 s, and the status recovers once every step is applied. Why: a reconciliation step failed (the last: {operation}), so part of what the configuration asks for does not hold until it succeeds."
                ),
            )),
        );
    }

    /// FR-REC-5: report, count, retry with exponential backoff (1 s to 60 s).
    fn failed(&mut self, f: Failure, attempt: String) {
        self.attempted = true;
        let count = crate::metrics::Totals::count(&mut self.totals().apply_failures, f.kind);
        error!(operation = %f.op, kind = f.kind.as_str(), errno = ?f.errno, extack = ?f.extack, failures = count, "apply_failed: {}", f.error);
        self.pending_events
            .push(failure_event(&f.op, f.kind, f.errno, f.extack.as_deref()));
        self.apply_failed(&f.op);
        // E1: a reload whose generation is not yet applied is partial, as
        // its answer.
        let applied = self.applied_generation;
        let hit: Vec<_> = self
            .reload_applying
            .extract_if(.., |r| r.target.is_none_or(|t| applied < t))
            .collect();
        for mut r in hit {
            r.steps.push(ReloadStep {
                code: Code::ApplyFailed,
                object: Object::new(ObjectKind::Artifact, f.kind.as_str()),
                operation: f.op.clone(),
                errno: f.errno,
            });
            self.reload_applied(r, false);
        }
        // FR-REC-5: a command not yet applied reports the failed step.
        if let Some(Active::Applying { answer, reply, .. }) =
            self.command.take_if(|c| matches!(c, Active::Applying { .. }))
        {
            let step = FailedStep {
                kind: step_kind(f.kind),
                operation: f.op.clone(),
                errno: f.errno,
            };
            let _ = reply.send(self.refreshed(answer).answer(None, vec![step]));
        }
        if let Some((family, table)) = f.route {
            // The view follows a route mutation only when it succeeds, but
            // a failed one may still have changed the table: it is re-read
            // before the next pass. FR-ROUTE-2's case: a failed IPv6
            // replacement can leave the table empty (the kernel removes the
            // members it inserted, and the old route is gone).
            self.reread.insert((family, table));
            if let Some(key) = self
                .paths
                .keys()
                .find(|k| k.family == family && self.layout.path_table(k.uplink) == table)
            {
                // FR-DISC-7: the path is not ready until discovery changes.
                let failure = RouteFailure {
                    operation: f.op.clone(),
                    errno: f.errno,
                    extack: f.extack.clone(),
                };
                self.route_failed.insert(*key, (f.error.clone(), failure));
            }
        }
        // The backoff grows while the same attempt keeps failing.
        let r = Retry::after(self.backoffs.get(&attempt));
        self.backoffs.insert(attempt, r);
        self.dirty = true;
    }

    /// FR-CFG-18 and FR-CFG-7: the configuration file as it is on disk,
    /// against the running configuration.
    fn config_file_checked(&mut self, c: worker::ConfigFile) {
        self.file_check = false;
        if self.reload.is_some() {
            return;
        }
        let since = events::now_rfc3339();
        let changed = if c.state.digest() == Some(self.cfg.digest.as_str()) {
            self.file_differs_since = None;
            false
        } else {
            self.file_differs_since.get_or_insert_with(Instant::now).elapsed() >= FILE_CHANGED_AFTER
        };
        let path = self.config_path.display().to_string();
        let mut findings = file_findings(&path, &self.cfg.digest, &c, changed, &since);
        // FR-CFG-13, on the system as observed.
        let unmanaged = checks::unmanaged_family(&self.cfg.config, &self.system, &c.forwarding);
        findings.extend(unmanaged.status_findings(&since));
        self.refresh_kill_switch();
        let findings = keep_since(&self.file_findings, findings);
        if findings != self.file_findings {
            for f in findings.iter().filter(|f| !self.file_findings.contains(f)) {
                warn!("{} {}", f.code().as_str(), f.summary());
            }
            self.file_findings = findings;
            self.status_dirty = true;
        }
    }

    /// The table, the flowtables and the ruleset are listed by the
    /// inspection lane; never while an application is in flight, after
    /// which they follow (IMPL-4, design note 11 D5, Fable PK11-F6);
    /// `full`: for a full reconciliation (FR-CT-2, FR-COEX-4).
    fn inspect_nft(&mut self, full: bool) {
        if self.inspection.is_some() {
            self.inspect_after = Some(self.inspect_after.unwrap_or(false) || full);
        } else if self.nft_flight.is_some() {
            self.inspect_again = true;
            self.inspection_full |= full;
        } else {
            self.inspection_full |= full;
            let seq = self.next_seq();
            let job = InspectJob::Inspect {
                seq,
                nft: self.cfg.firewall.nft_path.clone(),
            };
            match self.lanes.inspect(job) {
                Ok(()) => {
                    self.inspection = Some((seq, self.table_changes, self.nft_dispatched));
                    self.inspection_foreign = self.foreign_changes;
                }
                Err(Lost::Full) => self.inspect_again = true,
                Err(Lost::Closed) => self.lost(),
            }
        }
    }

    /// FR-KS-8: a third party removed or altered an artifact the kill
    /// switch depends on; the reason holds until the repair completes.
    fn kill_switch_compromised(&mut self) {
        warn!("an artifact the kill switch depends on was removed or altered by a third party: repairing it");
        self.condition(
            Code::KillSwitchCompromised,
            Object::daemon(),
            Some((
                "an artifact the kill switch depends on was removed or altered by a third party: repairing it".to_owned(),
                "Find and stop the program that changes PolyWAN's nftables table or rules: the log shows each repair (journalctl -u polywan). Why: until the repair completes, the kill switch may not stop traffic that should leave only through an overlay.".to_owned(),
            )),
        );
    }

    /// A transaction on nftables (design note 7 D10): another process's
    /// change of PolyWAN's table is repaired at once by a replacement
    /// (FR-FW-1, FR-KS-8), or held while its kind is in conflict
    /// (FR-COEX-4); the kernel's own changes and lost notifications lead to
    /// an inspection or a replacement.
    fn nftables_changed(&mut self, e: crate::netlink::nftables::Event) {
        use crate::netlink::nftables::{Event, INET};
        let ours = |tables: &[crate::netlink::nftables::Table]| {
            tables.iter().any(|t| t.family == INET && t.name == nft::TABLE)
        };
        let managed = self.cfg.firewall.mode == FirewallMode::Managed;
        // FR-OFL-5: every generation the attribution does not give to
        // PolyWAN retires; a transaction on no table of PolyWAN's is never
        // its own (design note 11 D6).
        // The scanner's verdict follows other software's changes within 1 s
        // (FR-OFL-8): an inspection, coalesced with one in flight.
        match &e {
            Event::Transaction { tables, .. } if !ours(tables) => self.foreign_ruleset_changed(),
            // The kernel's own change of another table (an owner's table
            // released, security L2 of 3b1).
            Event::Kernel(tables) if !ours(tables) => self.foreign_ruleset_changed(),
            Event::Overrun => self.offload_overrun(),
            _ => {}
        }
        match e {
            Event::Transaction { port, pid, tables }
                if ours(&tables) && nftctl::attribute(port, pid) == nftctl::Attribution::Other =>
            {
                self.offload_event(Cause::Ruleset);
                self.table_changed_by_other(Some(pid));
            }
            // External mode: as for a change of the loaded table (PK10-R18,
            // R21).
            Event::Kernel(tables) if ours(&tables) && !managed => self.external_changed(),
            Event::Overrun if !managed => self.external_changed(),
            Event::Kernel(tables) if ours(&tables) => self.inspect_nft(false),
            // A lost change cannot be excluded: the table is replaced.
            Event::Overrun if managed && self.nft_applied.is_none() => self.table_changes += 1,
            Event::Overrun if managed => {
                warn!("nftables notifications were lost (ENOBUFS): PolyWAN's table is replaced");
                // A replacement is owed; overruns that follow each other (a
                // replacement whose own notifications overflow the buffer)
                // space it out, 1 s to 60 s, instead of replacing without
                // end. A listing is taken at once: damage it shows is
                // confirmed and repaired without waiting.
                self.overruns += 1;
                self.overrun_due = true;
                let now = Instant::now();
                self.overrun_spacing = match self.last_overrun {
                    Some(last) if now < last + Duration::from_secs(60) => {
                        (self.overrun_spacing * 2).clamp(Duration::from_secs(1), Duration::from_secs(60))
                    }
                    _ => Duration::ZERO,
                };
                self.last_overrun = Some(now);
                self.inspect_nft(false);
                self.dirty = true;
            }
            // Other software's changes are package 11's (FR-OFL-5).
            _ => {}
        }
    }

    /// The administrator's table changed, or a change may have been lost
    /// (FR-FW-2): it is compared again, unknown until then, and a listing
    /// in flight is stale (PK10-R18, R21). UDP recovery's evaluation and a
    /// reset that deletes, in flight, stop only if no comparison matches
    /// within EXTERNAL_GRACE (`forget_external`): an administrator's frequent
    /// set updates do not stop every evaluation or reset (PK10-F13; owner
    /// 2026-10-28), and a lapse never lasts longer (PK10-R29).
    fn external_changed(&mut self) {
        self.external_matched = None;
        self.external_lapsed.get_or_insert_with(Instant::now);
        self.table_changes += 1;
        self.inspect_nft(false);
    }

    /// External mode's evidence is gone: UDP recovery's evaluation in
    /// flight stops before its next batch, to run again once a comparison
    /// matches (PK10-R22); a reset that deletes stops too, its label rules
    /// no longer known (PK10-R24).
    fn forget_external(&mut self) {
        self.external_matched = None;
        self.external_lapsed = None;
        self.cancel_recovery();
        if let Some(r) = self.resetting.as_ref().filter(|r| !r.dry_run) {
            r.cancel.cancel();
        }
    }

    /// The end of EXTERNAL_GRACE without a matching comparison.
    fn check_external_lapse(&mut self) {
        if self.external_lapsed.is_some_and(|t| t.elapsed() >= EXTERNAL_GRACE) {
            self.forget_external();
        }
    }

    /// Another process changed PolyWAN's table (`pid`, when known): in
    /// managed mode it is replaced (FR-FW-1, FR-KS-8, design note 7 D10).
    fn table_changed_by_other(&mut self, pid: Option<u32>) {
        if self.cfg.firewall.mode != FirewallMode::Managed {
            self.external_changed();
            return;
        }
        if self.nft_applied.is_none() {
            // Before the first application completes: no conflict to count,
            // but a change during it invalidates its listing (PK7-D20).
            self.table_changes += 1;
            return;
        }
        warn!(
            pid,
            "PolyWAN's nftables table was changed by another process: it is replaced"
        );
        if !self.table_tampered() {
            self.nft_missing = true;
        }
        self.dirty = true;
    }

    /// A third party removed or changed PolyWAN's table: counted (FR-COEX-4),
    /// the kill switch compromised (FR-KS-8); whether its repair is held,
    /// while the kind is in conflict and never with the kill switch on.
    fn table_tampered(&mut self) -> bool {
        self.count_removal(RepairedKind::Nftables, Removed::Table);
        self.table_changes += 1;
        let kill_switch = self.cfg.routing.overlay_kill_switch;
        if kill_switch {
            self.kill_switch_compromised();
        }
        let held = !kill_switch && !self.immediate_repairs(RepairedKind::Nftables);
        self.held_table |= held;
        held
    }

    /// A full reconciliation (FR-REC-6): a resynchronisation of the view
    /// requested from the Observer, the inspection of the nftables table,
    /// the repair of whatever both show missing.
    fn full_reconciliation(&mut self) {
        // The scenarios tell a held repair made here from an immediate one.
        debug!("full reconciliation started");
        if self.reload.is_none() && !std::mem::replace(&mut self.file_check, true) {
            let default = PathBuf::from(config::DEFAULT_PATH);
            self.lanes.check_config_file(
                self.config_path.clone(),
                self.cfg.digest.clone(),
                (self.config_path != default).then_some(default),
            );
        }
        self.request_resync();
        self.inspect_nft(true);
        self.offload.read_due = true;
        // The managers are read again (design note 9 D14), and the
        // WireGuard configuration files (FR-KS-9).
        if let Some(r) = &self.managers_reader {
            r.ask();
        }
        // FR-GRP-1: the units read again and every attachment verified.
        if let Some(g) = &self.groups {
            g.try_send(crate::groups::runtime::Command::Resync);
        }
        // FW11: a TCX change raises no traffic-control notification; the
        // same set watched again reads every device at once (design note 14
        // D12).
        if let Some(t) = &self.offload.tc_task
            && self.tc_gate == crate::groups::tcx::Gate::Query
        {
            t.watch(self.offload.tc_watched.clone());
        }
        self.read_endpoints();
        // WireGuard sends no notification for a change of its settings
        // (design note 9 D3).
        self.overlays.touch_all();
        self.sockets_due = true;
        self.exceptions_due = true;
        if self.full_round.is_none() {
            self.full_round = Some(FullRound {
                dumped: false,
                inspected: false,
                removals: self.removals_seen,
            });
        }
        // FR-REC-6: the managed settings are read again (forwarding
        // excepted) and set where they differ.
        if self.cfg.routing.manage_sysctls {
            let applied: Vec<SysctlScope> = self.sysctls_applied.keys().cloned().collect();
            for scope in applied {
                if !self.sysctls_flight.contains_key(&scope) {
                    self.sysctls_repair.insert(scope.clone());
                    self.sysctls_pending.insert(scope);
                }
            }
        }
        // Held repairs are made by this reconciliation.
        if std::mem::take(&mut self.held_table) {
            self.nft_missing = true;
        }
        self.route_failed.clear();
        // FR-MARK-4: pending clears are retried, and failed sweeps
        // (FR-KS-4).
        self.clear_failed.clear();
        self.sweeps.retry();
        self.full_pass = true;
        self.dirty = true;
    }

    /// Asks the Observer for a full resynchronisation; one more follows
    /// the one in flight.
    fn request_resync(&mut self) {
        if self.resync_flight {
            self.resync_again = true;
            return;
        }
        let request = observer::Request::Resync {
            scope: self.scope.clone(),
            old: Box::new(self.system.clone()),
        };
        match self.observer.try_send(request) {
            Ok(()) => {
                self.resync_flight = true;
                self.resyncs_sent += 1;
            }
            Err(mpsc::error::TrySendError::Full(_)) => self.resync_due = true,
            Err(mpsc::error::TrySendError::Closed(_)) => self.lost(),
        }
    }

    /// A re-read failed: it is tried again after a backoff (1 s to 60 s),
    /// and the passes that wait for it keep waiting (IMPL-4).
    fn read_failed(&mut self) {
        let r = Retry::after(self.backoffs.get(CONFIRM_ATTEMPT));
        self.backoffs.insert(CONFIRM_ATTEMPT.to_owned(), r);
    }

    /// What the Observer forwarded (design note 7 D2).
    fn observed(&mut self, o: observer::Observed) {
        match o {
            observer::Observed::Notifications(all) => {
                for n in all {
                    match n {
                        Notification::Message { message, port, flags } => {
                            self.notification(message, port, flags);
                            // After every message, so that a removal
                            // followed by its re-addition is seen, and a
                            // hold starts at the loss (FR-HEALTH-3).
                            self.check_holds(true);
                        }
                        Notification::Overrun => {
                            warn!("netlink notifications were lost (ENOBUFS): full resynchronisation");
                            self.end_holds();
                            self.routing_resync_owed = true;
                            self.offload_overrun();
                            self.full_reconciliation();
                        }
                        // Security review 11a 3b1, I1: possibly another
                        // program's route or rule (FR-OFL-5), counted; the
                        // next full reconciliation's dump shows the view.
                        Notification::Undecodable(n) => {
                            if self.undecodable == 0 {
                                // "offload retires" only while PolyWAN's
                                // table, applied or being applied, has a
                                // flowtable.
                                if self.nft_tables().any(|t| t.flowtable.is_some()) {
                                    warn!(
                                        "a netlink notification could not be decoded (it may be a route or rule of another program); offload retires"
                                    );
                                } else {
                                    warn!(
                                        "a netlink notification could not be decoded (it may be a route or rule of another program)"
                                    );
                                }
                            }
                            self.undecodable += n;
                            debug!(total = self.undecodable, "undecodable netlink notifications");
                            self.offload_event(Cause::ForeignRouting);
                        }
                    }
                }
            }
            observer::Observed::Resynced(v) => {
                self.resync_flight = false;
                self.resyncs_done += 1;
                // A resume waits for an uninterrupted resynchronisation sent
                // after it (PK12-D9: no round from a stale readiness): any
                // dump the State applies as its view, an interrupted one
                // included (the owed resynchronisation still follows,
                // Fable PK12B-F1); after RESUME_FAILURES failed dumps in a
                // row, the last view, with a warning, rather than no round
                // at all.
                if let Some(r) = &mut self.resume
                    && self.resyncs_done >= r.needed
                {
                    if v.is_ok() {
                        r.dumped = true;
                    } else {
                        r.failed += 1;
                        if r.failed >= RESUME_FAILURES {
                            warn!(
                                "after a resume, the view could not be read again: the paths are probed on the view read before"
                            );
                            r.dumped = true;
                        } else {
                            r.needed = self.resyncs_done + 1;
                            self.resync_due = true;
                        }
                    }
                }
                if v.is_ok() {
                    self.full_round_done(true);
                }
                match v {
                    Ok(v) => {
                        // FR-OFL-5: a difference the dump shows is another
                        // program's change (design note 11 F15).
                        if crate::offload::routing_differs(&self.system, &v.system) {
                            self.offload_event(Cause::ForeignRouting);
                        }
                        // The routing resynchronisation completes with an
                        // uninterrupted dump, unless one more follows (lost
                        // meanwhile); an interrupted one owes another and
                        // suspends until then (Codex PK11A-R17, R18).
                        if v.interrupted {
                            self.routing_resync_owed = true;
                            self.offload_reason(Code::OffloadResync, true);
                        } else if !self.resync_again {
                            self.routing_resync_owed = false;
                        }
                        self.offload_resync_check();
                        self.system = v.system;
                        // The identification before anything reads the new
                        // view (Fable PK12-F2); the dump resolved the
                        // uplinks itself (PK9-D16).
                        self.identify();
                        self.scope.resolve(&self.system.links);
                        self.resync_due |= v.interrupted;
                        // Removals the dump confirms (PK12-D10).
                        self.check_holds(false);
                    }
                    Err(e) => warn!("full reconciliation dump failed: {e}"),
                }
                if std::mem::take(&mut self.resync_again) {
                    self.request_resync();
                }
                self.release_resume();
                self.dirty = true;
            }
            observer::Observed::Reread(r) => {
                let sent = self.reread_flight.take().unwrap_or_default();
                match r {
                    Ok(tables) => {
                        // FR-OFL-5: what a re-read finds changed (a flush
                        // without notifications, an expired lifetime).
                        let mut changed = false;
                        for ((f, t), messages) in tables {
                            let before = crate::offload::table_routes(&self.system, f, t);
                            self.system.replace_table(&self.scope, f, t, &messages);
                            changed |= before != crate::offload::table_routes(&self.system, f, t);
                        }
                        if changed {
                            self.offload_event(Cause::ForeignRouting);
                        }
                        // Removals the re-read confirms (PK12-D10).
                        self.check_holds(false);
                        // Confirmed, unless asked again since it was sent.
                        self.confirm.retain(|t| !sent.contains(t) || self.reread.contains(t));
                        self.backoffs.remove(CONFIRM_ATTEMPT);
                    }
                    Err(e) => {
                        warn!("re-reading tables: {e}");
                        self.reread.extend(sent);
                        self.read_failed();
                    }
                }
                self.dirty = true;
            }
            observer::Observed::Rules(r) => {
                let deleted = self.rules_flight.take().unwrap_or_default();
                match r {
                    Ok(messages) => {
                        let dumped: Vec<crate::netlink::msg::ObservedRule> = messages
                            .iter()
                            .filter_map(|m| match m {
                                RouteNetlinkMessage::NewRule(r) => crate::netlink::msg::ObservedRule::parse(r),
                                _ => None,
                            })
                            .collect();
                        let before = crate::offload::rules(&self.system.rules);
                        self.system.rules.retain(|o| {
                            !deleted.iter().any(|d| d.message == o.message)
                                || dumped.iter().any(|d| d.message == o.message)
                        });
                        for m in &messages {
                            self.system.apply(&self.scope, m);
                        }
                        // FR-OFL-5: what the rules' re-read finds changed
                        // (Codex PK11A-R14).
                        if before != crate::offload::rules(&self.system.rules) {
                            self.offload_event(Cause::ForeignRouting);
                        }
                        self.backoffs.remove(CONFIRM_ATTEMPT);
                    }
                    Err(e) => {
                        warn!("re-reading rules: {e}");
                        self.rules_reread.get_or_insert_default().extend(deleted);
                        self.read_failed();
                    }
                }
                self.dirty = true;
            }
            observer::Observed::RouterAdvertisements(r) => self.router_advertisements(r),
            observer::Observed::Nftables(e) => self.nftables_changed(e),
            observer::Observed::Executed(done) => self.executed(done),
            observer::Observed::Retired(pid, succeeded) => {
                match nftctl::retire(pid, succeeded) {
                    nftctl::Retirement::Own => {}
                    // How `nft_path` runs `nft` (FR-OFL-5, night decision 12).
                    nftctl::Retirement::Exact => self.nft_path_forks(false),
                    nftctl::Retirement::Forked => self.nft_path_forks(true),
                    // A transaction counted for the child was another
                    // process's (PK7-D15).
                    nftctl::Retirement::Other => {
                        self.offload_event(Cause::Ruleset);
                        self.table_changed_by_other(None);
                    }
                    // A failed application, replaced again anyway: its
                    // listing no longer counts (PK7-D26).
                    nftctl::Retirement::Uncertain => self.table_changes += 1,
                }
                // A pass may wait for it (PK7-D27).
                self.dirty = true;
            }
        }
    }

    /// SIGHUP: a reload starts, or follows the one in progress (FR-CFG-3).
    fn start_reload(&mut self) {
        if self.reload.is_some() {
            self.reload_again = true;
            return;
        }
        if matches!(
            self.command,
            Some(Active::Persisting { .. } | Active::Forgetting { .. })
        ) {
            self.reload_deferred = true;
            return;
        }
        // A reload may bring the uplink back: its clear stops at the next
        // batch and the reload waits for it (design note 10 D6, PK10-D5).
        if let Some(c) = &self.clearing {
            c.cancel.cancel();
            self.reload_deferred = true;
            return;
        }
        let seq = self.next_seq();
        let if_digest = match &self.command {
            Some(Active::Reloading { if_digest, .. }) => if_digest.clone(),
            _ => None,
        };
        let context = worker::ReloadContext {
            structural: self.cfg.structural(),
            state_dir: self.cfg.state_dir.clone(),
            nft_path: self.cfg.firewall.nft_path.clone(),
            local_addresses: checks::local_addresses(&self.system),
            bindings: self.manifest.bindings.clone(),
            if_digest,
            links: self.system.links.clone(),
            bridge_vlans: self.system.bridge_vlans.clone(),
            ppp_clock: self.offload.ppp_clock.clone(),
            network_manager: self.managers.network_manager.as_ref().and_then(|n| n.ppp.clone()),
        };
        self.lanes.validate_reload(seq, self.config_path.clone(), context);
        self.reload = Some(ReloadPhase::Validating(seq));
    }

    fn reload_failed(&mut self, digest: Option<String>, errors: Vec<Diagnostic>) {
        for e in &errors {
            error!("reload rejected: {} {e}", e.code.as_str());
        }
        self.last_reload = Some(status::LastReload {
            at: events::now_rfc3339(),
            result: ReloadResult::Rejected,
            digest: digest.clone(),
        });
        self.last_reload_id = None;
        self.status_dirty = true;
        // A reload requested through the control socket gets the
        // findings (FR-API-3, FR-CFG-8, IMPL-11), unless another reload
        // follows.
        if !self.reload_again
            && let Some(Active::Reloading { reply, .. }) =
                self.command.take_if(|c| matches!(c, Active::Reloading { .. }))
        {
            let findings = errors
                .iter()
                .filter_map(|e| e.finding(Channel::Reload, &self.config_path))
                .collect();
            let answer = ReloadAnswer {
                result: ReloadResult::Rejected,
                digest: digest.clone(),
                findings,
                generation: None,
            };
            let _ = reply.send(Answer::json(StatusCode::CONFLICT, &answer));
        }
        // Diagnostics stay in the log (FR-API-2, IMPL-11): the event names
        // the codes only.
        let mut codes: Vec<Code> = Vec::new();
        for e in &errors {
            if !codes.contains(&e.code) {
                codes.push(e.code);
            }
        }
        self.pending_events.push(NewEvent::new(
            EventBody::ReloadFailed { digest, codes },
            "the configuration was not reloaded; the running configuration is kept",
        ));
        self.end_reload();
    }

    fn end_reload(&mut self) {
        self.reload = None;
        if std::mem::take(&mut self.reload_again) {
            self.start_reload();
        }
    }

    /// The validation of a reload: rejected, or bound in the manifest next,
    /// with the drain intent of removed uplinks pruned (FR-SEL-3), by the
    /// persistence lane.
    fn reload_validated(&mut self, outcome: worker::ReloadOutcome) {
        if !matches!(self.reload, Some(ReloadPhase::Validating(seq)) if seq == outcome.seq) {
            return;
        }
        if let Some(listing) = &outcome.running_flowtables {
            self.record_flowtables(listing, false);
        }
        let digest = outcome.digest;
        let mut v = match outcome.result {
            Ok(v) => v,
            Err(errors) => return self.reload_failed(digest, errors),
        };
        // FR-KS-6: rejected only when the reload introduces the conflict.
        let families = detect::reload_families(&self.cfg, &v.config, &self.system);
        if families.has_errors() {
            let errors = families.items.into_iter().filter(Diagnostic::is_error).collect();
            return self.reload_failed(digest, errors);
        }
        v.warnings.extend(families.items);
        // FR-CFG-16: the declared interfaces as the system shows them.
        let derived = crate::overlay::derive(&v.config, &self.system, &self.overlays.devices);
        let proposed = crate::identify::identify(&v.config, &self.system.links, &self.manifest.last_names);
        let refused = crate::overlay::checks(&v.config, &proposed, &self.system, &derived, false, false);
        if refused.has_errors() {
            let errors = refused.items.into_iter().filter(Diagnostic::is_error).collect();
            return self.reload_failed(digest, errors);
        }
        for w in &v.warnings {
            log_finding(w);
        }
        let checked = ReloadMeta {
            digest,
            warnings: v.warnings,
            files: v.files,
            groups: v.groups,
        };
        // FR-API-1, FR-MET-1: the listeners are prepared before the commit.
        let Some(api) = self.api.clone() else {
            let e = Diagnostic::not_applied("the API is not running");
            return self.reload_failed(checked.digest, vec![e]);
        };
        let seq = self.next_seq();
        self.lanes.prepare_api(seq, api, v.endpoints);
        self.reload = Some(ReloadPhase::Preparing {
            seq,
            config: Arc::new(*v.config),
            checked,
        });
    }

    /// The API listeners are prepared: the manifest binding follows.
    fn api_prepared(&mut self, seq: u64, result: std::result::Result<(), crate::api::PrepareError>) {
        let api = seq;
        let Some(ReloadPhase::Preparing {
            config: new, checked, ..
        }) = self
            .reload
            .take_if(|r| matches!(r, ReloadPhase::Preparing { seq: s, .. } if *s == seq))
        else {
            return;
        };
        if let Err((role, e)) = result {
            return self.reload_failed(checked.digest, vec![Diagnostic::listener_failed(role.setting(), e)]);
        }
        let drained: BTreeSet<UplinkId> = self
            .drained
            .iter()
            .copied()
            .filter(|id| new.uplink(*id).is_some())
            .collect();
        let drain = (drained != self.drained)
            .then(|| state::DrainState::of(drained.iter().filter_map(|id| new.uplink(*id)).map(|u| u.name.clone())));
        let seq = self.next_seq();
        let job = PersistJob::Bind {
            seq,
            config: Arc::clone(&new),
            drain,
        };
        match self.lanes.persist(job) {
            Ok(()) => {
                self.reload = Some(ReloadPhase::Binding {
                    seq,
                    api,
                    config: new,
                    drained,
                    checked,
                })
            }
            Err(Lost::Full) => {
                self.api_rollback(api);
                {
                    let e = Diagnostic::not_applied("the persistence queue is full");
                    self.reload_failed(checked.digest, vec![e])
                }
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    /// Undoes the API preparation `id` (A10: never dropped, outside the
    /// State).
    fn api_rollback(&mut self, id: u64) {
        if let Some(api) = self.api.clone() {
            self.lanes.spawn(async move { api.rollback(id).await });
        }
    }

    /// The manifest and the drain intent are written: the API manager
    /// serves the prepared listeners, then the reload commits.
    fn reload_bound(&mut self, seq: u64, result: std::result::Result<(), Vec<String>>) {
        let Some(ReloadPhase::Binding {
            api,
            config,
            drained,
            checked,
            ..
        }) = self
            .reload
            .take_if(|r| matches!(r, ReloadPhase::Binding { seq: s, .. } if *s == seq))
        else {
            return;
        };
        if let Err(errors) = result {
            self.api_rollback(api);
            let errors = errors.into_iter().map(Diagnostic::not_applied).collect();
            return self.reload_failed(checked.digest, errors);
        }
        let Some(manager) = self.api.clone() else {
            let e = Diagnostic::not_applied("the API is not running");
            return self.reload_failed(checked.digest, vec![e]);
        };
        let seq = self.next_seq();
        self.lanes.commit_api(seq, manager, api);
        self.reload = Some(ReloadPhase::Committing {
            seq,
            api,
            config,
            drained,
            checked,
        });
    }

    /// The API manager published and serves the new listeners (A4, A10):
    /// the reload commits; a failed publication, put back by the manager,
    /// fails it, and a manager that stopped stops the daemon.
    fn api_committed(&mut self, seq: u64, result: std::result::Result<(), crate::api::CommitError>) {
        let Some(ReloadPhase::Committing {
            api,
            config,
            drained,
            checked,
            ..
        }) = self
            .reload
            .take_if(|r| matches!(r, ReloadPhase::Committing { seq: s, .. } if *s == seq))
        else {
            return;
        };
        use crate::api::CommitError;
        let failure = match result {
            Ok(()) => return self.reload_commit(config, drained, checked),
            // A publication failed: what was published is back.
            Err(CommitError::Failed((role, e))) => Diagnostic::listener_failed(role.setting(), e),
            Err(CommitError::Stale) => {
                self.api_rollback(api);
                Diagnostic::not_applied("the API listeners' preparation was lost")
            }
            // The API is not served any more: an internal task ended
            // (FR-REC-7).
            Err(CommitError::Stopped) => {
                self.lost();
                Diagnostic::listener_failed("api.socket", "the API manager stopped")
            }
        };
        self.reload_failed(checked.digest, vec![failure]);
    }

    /// The reload commits: the new configuration runs.
    fn reload_commit(&mut self, config: Arc<Resolved>, drained: BTreeSet<UplinkId>, checked: ReloadMeta) {
        self.config_findings = status_findings(&checked.warnings);
        // FR-GRP-1: the groups task takes the new groups and their test's
        // result; a changed gate restarts the traffic-control reading.
        // FR-GRP-2: its check of the handshakes completes the answer.
        let mut handshakes = None;
        if let Some(c) = checked.groups {
            if c.gate != self.tc_gate {
                self.tc_gate = c.gate;
                self.tc_follow(false, BTreeSet::new());
            }
            if let Some(g) = &self.groups {
                self.groups_seq += 1;
                handshakes = Some(self.groups_seq);
                g.reload(c.setup, self.groups_seq);
            }
        }
        self.file_differs_since = None;
        self.file_findings.clear();
        let new = Arc::unwrap_or_clone(config);
        // E1: an earlier reload that no pass took yet is applied with this
        // one: superseded. One whose target is set completes on its own.
        let superseded: Vec<_> = self.reload_applying.extract_if(.., |r| r.target.is_none()).collect();
        for r in superseded {
            self.reload_applied(r, true);
        }
        self.reloads_committed += 1;
        self.reload_applying.push(ReloadApplication {
            id: self.reloads_committed,
            old: self.cfg.digest.clone(),
            new: new.digest.clone(),
            added: ReloadChanges::between(&self.cfg.config, &new.config),
            removed: ReloadChanges::between(&new.config, &self.cfg.config),
            handed_back: Family::ALL
                .into_iter()
                .filter(|f| self.cfg.manages(*f) && !new.manages(*f))
                .collect(),
            target: None,
            handshakes,
            steps: Vec::new(),
        });
        self.drained = drained;
        // FR-FW-7 counts by a downlink's index in the configuration.
        if new.downlinks != self.cfg.downlinks {
            self.forward_watch = forwarding::Watch::default();
        }
        // The next application tells how the new binary runs `nft`.
        if new.firewall.nft_path != self.cfg.firewall.nft_path {
            nftctl::forget_forking();
            self.nft_path_forks(false);
        }
        let closed = self.windows.reload(&self.cfg, &new);
        self.pending_events.extend(closed);
        // FR-COEX-5: the file sources are read again at a reload.
        if let Some(r) = &self.managers_reader {
            r.ask();
        }
        // FR-UDP-1: a path the reload removes (its uplink, or that family
        // on it) counts as failed, evaluated without the delay; every
        // failed path is evaluated again, and the evaluation in flight
        // stops (PK10-D7).
        let now = Instant::now();
        for u in &self.cfg.uplinks {
            for f in u.families() {
                let kept = new.uplinks.iter().any(|n| n.id == u.id && n.path(f).is_some());
                let key = PathKey {
                    uplink: u.id,
                    family: f,
                };
                if !kept && self.cfg.manages(f) {
                    let ifindex = self.paths.get(&key).and_then(|p| p.discovered.as_ref()?.ifindex);
                    let removed = crate::recovery::Removed {
                        uplink: u.name.clone(),
                        ifindex,
                    };
                    self.recovery.removed(key, removed, now);
                }
            }
        }
        self.recovery.reloaded();
        self.cancel_recovery();
        // FR-KS-10: a window newly possible (the kill switch or the option
        // turned on) is decided by a read from now on, not by the peers
        // read before (Codex NM-I11).
        let opted = |c: &Resolved, i: &str| {
            c.routing.overlay_kill_switch && c.overlays.iter().any(|o| o.interface == i && o.bootstrap_dns)
        };
        let newly: Vec<String> = new
            .overlays
            .iter()
            .filter(|o| opted(&new, &o.interface) && !opted(&self.cfg, &o.interface))
            .map(|o| o.interface.clone())
            .collect();
        self.overlays.read_peers_again(&newly);
        self.cfg = new;
        // FR-KS-6: a reload may enable the kill switch.
        self.exceptions_due = true;
        // FR-PORTAL-1, FR-PORTAL-2: a reload keeps the window unless it
        // removes its uplink or would refuse it.
        if let Some(e) = self.portal.reload(&self.cfg, &self.drained) {
            self.pending_events.push(e);
        }
        // FR-KS-4: a reload that turns the kill switch on installs the open
        // window's gate: its sweep is recorded first, or the window ends.
        if let Some(id) = self.portal.uplink().filter(|_| crate::portal::authorises(&self.cfg))
            && let Err(e) = self.sweeps.add(id)
        {
            warn!("the portal-login window ends: its record could not be written: {e}");
            self.pending_events.extend(self.portal.end(PortalEndReason::Config));
        }
        // The new configuration's identification before anything reads it
        // (FR-DISC-1; Fable PK12A-F4): what a reload removed leaves the
        // barrier.
        self.identity_pending
            .retain(|k| self.cfg.uplink(k.uplink).is_some_and(|u| u.path(k.family).is_some()));
        // An unchanged identification keeps its devices, not its findings:
        // a reload that turns the kill switch on or off changes an unguarded
        // conflict's severity (Codex Mythos r3).
        if self.identify().is_none() {
            self.refresh_identity_findings();
        }
        // FR-UDP-1: recovery turned off stops every deletion at once; a
        // reset also stops when what it judges changed (PK10-R1).
        if let Some(r) = &self.resetting
            && (!self.cfg.udp_recovery_on() || {
                let plan = self.reset_plan(r.uplink.as_deref(), r.dry_run);
                (plan.paths, plan.direction.downlinks) != r.inputs
            })
        {
            r.cancel.cancel();
        }
        self.refresh_bindings();
        self.refresh_forwarding();
        self.refresh_kill_switch();
        self.refresh_record();
        self.endpoints_now(checked.files);
        // FR-KS-10: the peers read while the kill switch was off may be
        // stale; turned on, the window's evaluation reads them again
        // (PK9-F50).
        if self.cfg.routing.overlay_kill_switch {
            self.overlays.touch_all();
        }
        // With the new configuration's names (Fable PK12A-F10).
        self.nft_inputs.identified = self.table_names();
        self.nft_table = nft_table(&self.cfg, &self.nft_inputs);
        // FR-FW-2: the loaded table against the new derivation at once.
        if self.cfg.firewall.mode == FirewallMode::External {
            self.inspect_nft(false);
        }
        // Paths exist only for configured uplinks: those of removed uplinks
        // go at once, with their probers, and so do their metrics' totals
        // (an id names one uplink until it is forgotten, FR-MARK-4).
        let configured: BTreeSet<UplinkId> = self.cfg.uplinks.iter().map(|u| u.id).collect();
        self.totals().prune(&self.cfg);
        self.prune_paths(|k| configured.contains(&k.uplink));
        let scope = Scope::of(&self.cfg);
        self.scope.identities = scope.identities;
        self.scope.overlays = scope.overlays;
        if self.scope.resolve(&self.system.links) {
            self.reread_main();
        }
        // The settings of removed uplinks' interfaces are no longer PolyWAN's
        // to apply, nor their retries to keep: re-added, they start afresh.
        // Every scope is checked again; settings applied earlier keep their
        // paths ready meanwhile (only new ones are a prerequisite).
        let wanted = self.wanted_sysctls();
        self.sysctls_applied.retain(|s, _| wanted.contains_key(s));
        self.sysctls_pending = wanted.into_keys().collect();
        let kept = |i: &String| self.sysctls_pending.contains(&SysctlScope::Interface(i.clone()));
        self.sysctl_retries.retain(|i, _| kept(i));
        self.sysctls_failed.retain(|i, _| kept(i));
        // Only checked from now on: nothing waits for the backoff of a
        // failed application.
        if !self.cfg.routing.manage_sysctls {
            self.sysctl_retries.clear();
            self.sysctls_failed.clear();
            self.backoffs.remove(SYSCTL_ATTEMPT);
        }
        // Settings of the previous configuration still being applied are
        // forgotten: their completions only update the manifest.
        self.sysctls_flight.clear();
        self.bus.select("email", Some(email_selection(&self.cfg)));
        self.notify_config.send_replace(Arc::new(self.cfg.notify.clone()));
        info!("the reloaded configuration is committed; PolyWAN applies it");
        // `partial` once the application completes with a failed step (E1).
        self.last_reload = Some(status::LastReload {
            at: events::now_rfc3339(),
            result: ReloadResult::Applied,
            digest: Some(self.cfg.digest.clone()),
        });
        self.last_reload_id = Some(self.reloads_committed);
        self.offload_reload = true;
        // A new configuration restarts FR-OFL-9's sequence: no earlier
        // failure is attributed to its table (Fable PK11A-F40, Codex
        // PK11A-R50).
        self.offload.restart_sequence();
        // Committed: the API's reload completes when applied.
        if !self.reload_again
            && let Some(Active::Reloading { reply, received, .. }) =
                self.command.take_if(|c| matches!(c, Active::Reloading { .. }))
        {
            let findings = checked
                .warnings
                .iter()
                .filter_map(|w| w.finding(Channel::Reload, &self.config_path))
                .collect();
            self.command = Some(Active::Applying {
                target: None,
                since: received,
                answer: Pending::Reload {
                    digest: checked.digest,
                    findings,
                    handshakes,
                    handshake_steps: Vec::new(),
                },
                reply,
            });
        }
        self.dirty = true;
        self.end_reload();
    }

    /// A completion of a lane.
    fn completion(&mut self, done: Done) {
        match done {
            Done::NftApplied {
                seq,
                result,
                listing,
                removed,
                fenced,
            } => self.nft_applied(seq, result, listing, removed, fenced),
            Done::NftInspected {
                seq,
                table,
                ruleset,
                scan,
                names,
            } => {
                if let Some((_, changes, dispatched)) = self.inspection.take_if(|(s, ..)| *s == seq) {
                    // This flight's count of foreign changes, before an
                    // inspection dispatched below replaces it (PK11B-T49).
                    let foreign_stale = self.inspection_foreign != self.foreign_changes;
                    let full = std::mem::take(&mut self.inspection_full);
                    let after = self.inspect_after.take();
                    // A listing that arrives while a transaction is in flight
                    // may predate it, and is discarded (design D10); one more
                    // follows its completion. A listing taken before a third
                    // party's change that the State has seen since, or
                    // before an application dispatched since (the inspection
                    // lane runs beside the nftables lane, design note 11
                    // D5), is stale: it must not cancel the repair that
                    // change requires (PK7-R1); it is taken again. One asked
                    // for meanwhile follows (CG-R3).
                    let inspected = ruleset.is_ok() && table.is_ok();
                    // An application in flight now was dispatched after the
                    // listing: stale, and the listing taken again follows
                    // its completion (`inspect_nft`).
                    let stale = changes != self.table_changes || dispatched != self.nft_dispatched;
                    if stale {
                        self.inspect_nft(full || after == Some(true));
                    } else {
                        self.check_nft(table, names.as_ref());
                        // A full reconciliation this listing completes
                        // needs no second one.
                        if let Some(f) = after {
                            self.inspect_nft(f && !(full && inspected));
                        }
                    }
                    self.record_flowtables(&ruleset, full);
                    self.record_writers(&ruleset);
                    if stale {
                    } else if foreign_stale {
                        // Another program changed nftables since: the
                        // inspection that change asked for follows.
                        self.inspect_nft(false);
                    } else {
                        self.record_scan(&ruleset, scan);
                    }
                    if full && inspected && !stale && !self.inspect_again {
                        self.full_round_done(false);
                    } else if full {
                        // AS-17's report (register: a conflict not cleared
                        // under the gate's load): why this listing does not
                        // complete the round.
                        debug!(
                            inspected,
                            stale,
                            again = self.inspect_again,
                            "full reconciliation's inspection to be repeated"
                        );
                    }
                    self.dirty = true;
                }
            }
            Done::NftCounters { seq, counters, chains } => self.counters_read(seq, counters, chains),
            Done::OffloadSample { seq, sample } => self.offload_sampled(seq, sample),
            Done::Sysctls {
                seq,
                scope,
                result,
                manifest,
            } => {
                self.set_manifest(manifest);
                self.sysctls_done(seq, scope, result);
            }
            Done::Bound { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.reload_bound(seq, result);
            }
            Done::Relinquished { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.relinquished(seq, result);
            }
            Done::Named { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.names_written(seq, result);
            }
            Done::Reload(outcome) => self.reload_validated(outcome),
            Done::ConfigFile(c) => self.config_file_checked(c),
            Done::ApiPrepared { seq, result } => self.api_prepared(seq, result),
            Done::ApiCommitted { seq, result } => self.api_committed(seq, result),
            Done::Drained { seq, result } => self.drained(seq, result),
            Done::WindowWritten { seq, result } => self.window_written(seq, result),
            Done::OverlaysWritten { result } => self.overlays_written(result),
            Done::GatewayMissing {
                path,
                interface,
                delay,
                causes,
            } => self.gateway_missing(path, &interface, &delay, &causes),
            Done::Endpoints { seq, read } => self.endpoints_read(seq, read),
            Done::OffloadRead { seq, read, ended } => self.offload_read(seq, read, ended),
            Done::Tailscale { seq, result } => self.tailscale_read(seq, result),
            Done::Forgotten { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.forgotten(seq, result);
            }
            // A recovery held by the clear or the reset may now be due
            // (FR-UDP-1): its delay's wake-up has passed.
            Done::Cleared { seq, result } => {
                self.cleared(seq, result);
                self.schedule_recovery(false);
            }
            Done::Reset { seq, result } => {
                self.reset_done(seq, result);
                self.schedule_recovery(false);
            }
            Done::Recovered { seq, result } => self.recovered(seq, result),
            Done::Swept { seq, result } => {
                self.swept(seq, result);
                self.schedule_recovery(false);
            }
            Done::IptablesRaw { seq, saved } => self.iptables_read(seq, saved),
            Done::Transport { seq, result } => self.transport_read(seq, result),
            Done::Released { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.released(seq, result);
                self.schedule_recovery(false);
            }
            Done::Wireguard { job, result } => {
                if self.overlays.completed(&job, result, std::time::Instant::now()) {
                    self.dirty = true;
                }
            }
            Done::Sockets { seq, result } => self.sockets_read(seq, result),
            Done::Exceptions { seq, result } => self.exceptions_swept(seq, result),
        }
    }

    async fn event_loop(
        &mut self,
        mut inbox: mpsc::Receiver<Item>,
        mut orders_rx: mpsc::Receiver<Order>,
        mut supervised: Ended,
    ) -> Result<()> {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        let mut hup = signal(SignalKind::hangup())?;
        let mut next_full = Instant::now() + self.cfg.routing.reconcile_interval;
        // The scanner's first verdict before offload's objects are installed
        // (design note 11 D8), after the table's installation if in flight.
        self.inspect_nft(false);
        let signal = loop {
            // FR-PORTAL-2: a window at its end ends before the pass.
            self.check_portal();
            // FR-PROBE-4: due rounds start before the pass, and again after
            // it for the triggers it found (PK12-D19).
            self.dispatch_rounds();
            // Offload's plan, its suspension and its retirement come before
            // the pass's barriers (Codex PK11-D3): the pass's nftables step
            // then waits for them.
            if self.dirty {
                self.offload_plan();
            }
            // The yield lasts until a pass finds the lane free: an ended
            // `nft` child not yet retired holds the pass back too (PK7-D27),
            // and its retirement wakes the next one.
            let yielding = self.retire_yield;
            let yielded = yielding && self.nft_lane_free();
            if yielded {
                self.retire_yield = false;
            }
            if !yielding {
                self.dispatch_retirement();
            }
            if self.dirty {
                self.dirty = false;
                self.step();
                self.schedule_recovery(self.planned);
                self.status_dirty = true;
                // The generation that includes the command's change (FR-API-3)
                // and the committed reload's (E1).
                if self.planned
                    && let Some(Active::Applying {
                        target: target @ None, ..
                    }) = &mut self.command
                {
                    *target = Some(self.desired_generation);
                }
                if self.planned {
                    for r in self.reload_applying.iter_mut().filter(|r| r.target.is_none()) {
                        r.target = Some(self.desired_generation);
                    }
                }
            }
            // After the pass that a completed retirement yielded to: the
            // next one waits for what that pass dispatched, if anything.
            if yielded {
                self.dispatch_retirement();
            }
            self.check_command();
            self.check_reload_applied();
            self.check_external_lapse();
            self.dispatch_clear();
            self.dispatch_sweep();
            self.dispatch_wireguard();
            self.dispatch_tailscale();
            if let Some(e) = self.fatal.take() {
                bail!("{e}");
            }
            self.dispatch_rounds();
            self.flush_events();
            self.announce_start();
            self.notify_systemd();
            self.release_token();
            // AS-86: a test build can stall the State between two
            // operations.
            crate::test_hooks::stall("state").await;
            if std::mem::take(&mut self.resync_due) {
                info!("a netlink dump was still interrupted after its retries: full resynchronisation");
                // FR-OFL-5, FR-OFL-9: a resynchronisation retires, and
                // suspends until it completes (Codex PK11A-R13, R18; the
                // startup dump's interruption included).
                self.routing_resync_owed = true;
                self.offload_overrun();
                next_full = next_full.min(Instant::now() + RESYNC_AFTER_INTERRUPTED);
            }
            // Only retries that no pass has seen due wake the loop: one that
            // a pass saw due is running or held by work in flight, whose
            // completion starts the next pass (PK7-R4: no wake-up in the
            // past while it runs).
            let wake = self
                .backoffs
                .values()
                .chain(self.sysctl_retries.values())
                .chain(self.names_retry.as_ref())
                .map(|r| r.at)
                .filter(|at| *at > self.last_pass)
                .chain(self.notify_retry)
                .chain(self.overrun_next().filter(|w| self.overrun_due && *w > self.last_pass))
                .chain(self.next_trial())
                .chain(self.next_expiry())
                .chain(
                    self.windows
                        .next_deadline()
                        .into_iter()
                        .chain(self.portal.next_deadline())
                        .map(|d| Instant::now() + Duration::from_millis(d.saturating_sub(now_ms()))),
                )
                .chain(
                    self.overlays
                        .next_wake()
                        .map(Instant::from_std)
                        .filter(|at| *at > self.last_pass),
                )
                // FR-DISC-3: a settling period's end, a retained gateway's
                // expiry.
                .chain({
                    let (now, boottime_ms) = (Instant::now(), now_ms());
                    self.gateways
                        .values()
                        .filter_map(move |g| g.next_wake(now.into_std(), boottime_ms))
                        .map(Instant::from_std)
                        .filter(|at| *at > self.last_pass)
                })
                .chain(self.paths.values().filter_map(|p| match p.gateway_wait {
                    Some((since, false)) => Some(since + gateway_warning()),
                    _ => None,
                }))
                // FR-PROBE-4: the end of a path's wait for its probe route
                // and rules.
                .chain(
                    self.paths
                        .values()
                        .filter_map(|p| p.probe_wait.as_ref().map(|(w, _)| *w + PROBE_WAIT))
                        .filter(|at| *at > self.last_pass),
                )
                .chain(match &self.command {
                    Some(Active::Applying { since, .. } | Active::Clearing { since, .. }) => {
                        Some(*since + COMMAND_WAIT)
                    }
                    _ => None,
                })
                // FR-UDP-1: a delay's end, a failed evaluation's retry, owed
                // a pass even when it ended while an item was handled.
                .chain(self.recovery.next_wake(self.last_pass))
                // PK10-R29: a lapse of external mode's evidence at its bound.
                .chain(self.external_lapsed.map(|t| t + EXTERNAL_GRACE))
                // FR-API-4: a reset's answer at its bound (PK10-R5).
                .chain(
                    self.resetting
                        .as_ref()
                        .filter(|r| r.reply.is_some())
                        .map(|r| r.since + crate::api::RESET_WAIT),
                )
                // D11: a storm's end once its retirements age out.
                .chain(self.offload.storm.next_wake().map(Instant::from_std))
                // FR-OFL-5: a batch's beginning; one already due waits for
                // the completion that holds it.
                .chain({
                    let now = Instant::now();
                    self.offload
                        .retire
                        .deadline()
                        .map(Instant::from_std)
                        .filter(|at| *at > now || !self.retirement_waits())
                })
                .fold(next_full, Instant::min);
            // FR-FW-7, FR-KS-6: the counters, every 10 s.
            let counters = self.counters_wanted().then_some(self.next_counters);
            let wake_any = counters.map_or(wake, |c| c.min(wake));
            // Offload's sample of the evidence sets, every 30 s.
            let wake_any = self.offload_sample_due().map_or(wake_any, |s| s.min(wake_any));
            let wake_any = if self.tailscale_wanted() && self.tailscale_flight.is_none() {
                wake_any.min(self.next_tailscale)
            } else {
                wake_any
            };
            // FR-PROBE-4: the next round's start, a deadline of the loop
            // only: it never makes a pass (PK12-D19).
            let wake_any = self.next_round().map_or(wake_any, |r| r.min(wake_any));
            // The WireGuard reads due, likewise (Fable NM-F7): the loop
            // dispatches them, a read that changes something asks for a pass.
            let wake_any = self
                .overlays
                .next_read()
                .map(Instant::from_std)
                .map_or(wake_any, |r| r.min(wake_any));
            // FR-PROBE-4: the suspend offset, at least once per second.
            let wake_any = wake_any.min(self.next_suspend_check);
            // FR-EV-4: a damped event at its object's 10 s (no pass: the
            // loop's flush emits it).
            let wake_any = self.damper.next_due().map_or(wake_any, |d| d.min(wake_any));
            let checkpoint_due = self.last_checkpoint + Duration::from_secs(30);
            tokio::select! {
                i = inbox.recv() => match i {
                    Some(Item::Observed(o)) => self.observed(o),
                    Some(Item::Done(d)) => self.completion(d),
                    Some(Item::Probe(r)) => self.probe_report(r),
                    Some(Item::Token(t)) => self.heartbeat_token(t),
                    Some(Item::Managers(v)) => self.managers_read(v),
                    Some(Item::Advertisements(e)) => self.advertisements(e),
                    Some(Item::Neighbours(generation, n)) => self.neighbours(generation, n),
                    Some(Item::Tc(generation, r)) => self.tc_reading(generation, r),
                    Some(Item::Xfrm(generation, x)) => self.xfrm(generation, x),
                    Some(Item::Groups(p)) => self.groups_published(p),
                    None => bail!("the State's inbox closed"),
                },
                Some(o) = orders_rx.recv(), if self.command.is_none() && self.reload.is_none() => self.start_order(o),
                ended = &mut supervised => bail!("an internal task ended unexpectedly: {ended}"),
                _ = sleep_until(wake_any) => {
                    if counters.is_some_and(|c| Instant::now() >= c) {
                        self.read_counters();
                    }
                    self.offload_sample();
                    if Instant::now() < wake {
                        // Only the counters, a sample or a damped event
                        // were due.
                    } else if Instant::now() >= next_full {
                        next_full = Instant::now() + self.cfg.routing.reconcile_interval;
                        self.full_reconciliation();
                    } else {
                        // An expiry, a retry or a warning: the pass handles
                        // each (an expiry by reread_expired).
                        self.dirty = true;
                    }
                }
                _ = sleep_until(checkpoint_due) => self.write_checkpoint(),
                _ = hup.recv() => self.start_reload(),
                _ = term.recv() => break "TERM",
                _ = int.recv() => break "INT",
            }
        };
        // FR-EV-1: `daemon_stopping` when the stop begins, before the
        // windows' ends that the stop causes.
        let on_shutdown = match self.cfg.routing.on_shutdown {
            OnShutdown::Keep => crate::doc::OnShutdown::Keep,
            OnShutdown::Cleanup => crate::doc::OnShutdown::Cleanup,
        };
        self.pending_events.push(NewEvent::new(
            EventBody::DaemonStopping {
                signal: signal.to_owned(),
                on_shutdown,
            },
            format!(
                "polywan is stopping (SIG{signal}), on_shutdown = {}",
                on_shutdown.as_str()
            ),
        ));
        self.flush_events();
        // IMPL-12: `STOPPING=1` first: from now on `TimeoutStopSec=` bounds
        // the stop, and no keep-alive follows (the heartbeat ends).
        if let Some(n) = self.notifier.as_ref() {
            n.lock().unwrap_or_else(|e| e.into_inner()).stopping();
        }
        self.heartbeat = None;
        // AS-86: a test build can stall the stop.
        crate::test_hooks::stall("stop").await;
        // The stop admits no pass; the batch and the table change in flight
        // settle first, within their deadlines (design note 7 D13).
        let deadline = Instant::now() + nftctl::DEADLINE + reconcile::MUTATION_DEADLINE;
        while self.batch_flight.is_some() || self.nft_flight.is_some() {
            match tokio::time::timeout_at(deadline, inbox.recv()).await {
                Ok(Some(Item::Observed(o))) => self.observed(o),
                Ok(Some(Item::Done(d))) => self.completion(d),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        // IMPL-7: every stop removes the offload objects (FR-OFL-9) and ends
        // the windows.
        if self.cfg.firewall.mode == FirewallMode::Managed {
            self.stop_offload().await;
        }
        match Client::new() {
            Ok(c) => end_windows(&self.cfg, self.layout, &self.system, &c).await,
            Err(e) => warn!("ending the windows: {e}"),
        }
        // FR-KS-7: the filter follows `on_shutdown`.
        if self.cfg.routing.overlay_kill_switch {
            match self.cfg.routing.on_shutdown {
                OnShutdown::Keep => {
                    info!("the kill switch's filter stays in place while PolyWAN is stopped, without repair")
                }
                OnShutdown::Cleanup => info!("cleanup removes the kill switch's filter: protection ends now"),
            }
        }
        let closed = self.windows.stop();
        self.pending_events.extend(closed);
        self.pending_events.extend(self.portal.end(PortalEndReason::Stopped));
        self.flush_events();
        // The batch holding `daemon_stopping` and the email still waiting
        // get their last attempt (bounded by mail::SHUTDOWN).
        if let Some(mail) = self.mail.take() {
            let (done, wait) = tokio::sync::oneshot::channel();
            if mail.send(done).is_ok() {
                let _ = tokio::time::timeout(crate::mail::SHUTDOWN + Duration::from_secs(1), wait).await;
            }
        }
        for p in self.paths.values_mut() {
            p.prober = None;
        }
        // The API sockets go first, then the lanes (a running write
        // completes), so that the last checkpoint is not overwritten by an
        // older one.
        if let Some(api) = self.api.take() {
            api.shutdown().await;
        }
        // FR-REC-4: with cleanup, the groups task removes its pins and ends,
        // so that nothing is attached after cleanup (which removes any
        // left).
        if self.cfg.routing.on_shutdown == OnShutdown::Cleanup
            && let Some(g) = self.groups.take()
            && let Ok(Err(e)) = tokio::time::timeout(Duration::from_secs(10), g.remove_all()).await
        {
            warn!("{e}");
        }
        drop(self.io.take());
        self.write_checkpoint_now();
        if self.cfg.routing.on_shutdown == OnShutdown::Cleanup {
            crate::cleanup::run(&self.cfg.config, &self.state_dir).await?;
        }
        // IMPL-12: the end of a clean stop.
        crate::runrecord::stopped(&self.state_dir, &self.boot_id, &self.run_started);
        Ok(())
    }

    /// FR-OFL-9, IMPL-7 (design note 11 D10): every stop removes the
    /// offload objects, whatever `on_shutdown`: the table without them (nor
    /// the windows' elements, which end too), verified by reading it back,
    /// else the removal by fixed names; `polywan remove-offload`, after the
    /// exit, is the last resort.
    async fn stop_offload(&mut self) {
        let nft = self.cfg.firewall.nft_path.clone();
        // The flowtables' listing: no set elements to read.
        let absent = || async {
            nftctl::flowtables(&nft)
                .await
                .is_ok_and(|v| !nftctl::lists_flowtable(&v))
        };
        if absent().await {
            return;
        }
        // Under a hold (FR-COEX-4) the table is not replaced: by name only
        // (security review 11a 3c, I5).
        if !self.held_table {
            let inputs = TableInputs {
                windows: Vec::new(),
                offload: None,
                ..self.nft_inputs.clone()
            };
            let table = nft_table(&self.cfg, &inputs);
            let replaced = match state::boottime_ms() {
                Ok(now) => nftctl::apply(&nft, &table.transaction(now)).await,
                Err(e) => Err(format!("reading CLOCK_BOOTTIME: {e}")),
            };
            if replaced.is_ok() && absent().await {
                info!("offload objects removed");
                return;
            }
            if let Err(e) = replaced {
                warn!("replacing the table without the offload objects: {e}; they are removed by name");
            }
        }
        match crate::offload::remove::apply(&nft, &nft::offload_removal()).await {
            Ok(_) => info!("offload objects removed by name"),
            Err(e) => {
                error!("offload removal failed at the stop: {e}; `polywan remove-offload` tries again after the exit")
            }
        }
    }

    fn dry_run(&mut self) -> Result<()> {
        // Cold-start view: every ready path is up (FR-HEALTH-1).
        let discovered = discover::discover(
            &self.cfg,
            &self.identification,
            &self.system,
            self.protocol,
            &self.holders,
        );
        for (key, d) in discovered {
            let ready = d.ready.is_ok();
            let reason = d.ready.as_ref().err().copied().unwrap_or(Reason::Startup);
            info!(uplink = key.uplink.get(), family = %key.family, ready, reason = %reason, "dry run: path");
            self.paths
                .insert(key, PathRuntime::new(Some(d), Machine::new(ready, reason, None)));
        }
        let mut input = Input::default();
        for (key, p) in &self.paths {
            let d = p.discovered.as_ref().expect("set above");
            input.paths.insert(
                *key,
                PathInput {
                    ready: d.ready.as_ref().ok().copied(),
                    local_addresses: d.local_addresses.clone(),
                    healthy: p.machine.is_up(),
                    drained: self.drained.contains(&key.uplink),
                },
            );
        }
        for family in Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)) {
            let candidates = select::default_candidates(&self.cfg, &input.paths, family);
            input.active.insert(
                family,
                select::active_set(&candidates, self.cfg.routing.all_down_policy, &BTreeSet::new()),
            );
            for (number, selected) in select::selections(&self.cfg, &input.paths, family) {
                input.selected.insert((number, family), selected.members);
            }
        }
        input.interfaces = Input::current_interfaces(&self.cfg, &self.identification);
        // The producers as a pass derives them.
        self.overlays.derive(&self.cfg, &self.system);
        input.overlays = self.overlays.inputs();
        input.vpn_default = self.observe_vpn_default();
        let desired = plan::plan(&self.cfg, &input);
        let families: Vec<Family> = Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)).collect();
        let ops = reconcile::diff(
            &self.system,
            &DiffInput {
                layout: self.layout,
                protocol: self.protocol,
                families: &families,
                before_nft: &desired,
                desired: &desired,
                nft_pending: self.cfg.firewall.mode == FirewallMode::Managed,
                phase: reconcile::Phase::Installing,
                managed: self.cfg.firewall.mode == FirewallMode::Managed,
                elements: &BTreeSet::new(),
                withdrawals_only: false,
            },
        );
        for op in &ops {
            info!("dry run: would {op}");
        }
        for d in sysctl::differences(&sysctl::desired(&self.cfg, &self.identification), sysctl::read)? {
            info!(
                "dry run: would set {} = {} (now {})",
                d.setting.display(),
                d.setting.value,
                d.current
            );
        }
        info!(operations = ops.len(), "dry run complete; nothing was changed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-UDP-5 as amended: one interface, then several with their counts
    /// (PK11B-T26).
    #[test]
    fn undeclared_texts_name_the_interfaces() {
        let (s, d) = undeclared_texts("a", Family::V4, &[("docker0".into(), 3)]);
        assert_eq!(
            s,
            "3 UDP flows from docker0 stay on the failed line a (ipv4): it is not a downlink"
        );
        assert!(d.starts_with("Declare docker0 as a [[downlink]]"), "{d}");
        let (s, d) = undeclared_texts("b", Family::V6, &[("docker0".into(), 2), ("virbr0".into(), 20)]);
        assert_eq!(
            s,
            "22 UDP flows from docker0 (2) and virbr0 (20) stay on the failed line b (ipv6): they are not downlinks"
        );
        assert!(
            d.starts_with("Declare docker0 and virbr0 each as a [[downlink]]"),
            "{d}"
        );
    }

    #[test]
    fn remembered_cuts_keep_the_record_and_filter_the_files() {
        // The record's prefixes are cuts already, an aggregate such as
        // fc00::/7 included (PK9-R22); a file's AllowedIPs pass the route
        // filter: a /0 or a /1 cuts nothing; Tailscale's ranges follow
        // the flag.
        let cfg = crate::config::resolved(
            "[routing]\noverlay_kill_switch = true\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n\
             [uplink.ipv4]\n[[overlay]]\ninterface = \"wg0\"\n[[overlay]]\ninterface = \"tailscale0\"\n",
        );
        let mut record = state::OverlayRecord::default();
        record.overlays.entry("wg0".into()).or_default().prefixes = vec!["fc00::/7".into()];
        record.overlays.entry("tailscale0".into()).or_default().tailscale = true;
        let allowed: BTreeMap<String, Vec<ipnet::IpNet>> = [(
            "wg0".to_owned(),
            vec![
                "0.0.0.0/0".parse().unwrap(),
                "0.0.0.0/1".parse().unwrap(),
                "10.20.0.0/16".parse().unwrap(),
            ],
        )]
        .into();
        let cuts = remembered_cuts(&cfg, &record, &allowed);
        let s = |i: &str| cuts[i].iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(s("wg0"), ["fc00::/7", "10.20.0.0/16"]);
        assert_eq!(s("tailscale0"), ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]);
    }

    /// AS-82's takeover (FR-DISC-1): a path waits while the applied
    /// flowtable lists its name with the index of a device still present
    /// (the renamed-away one, hooked on Linux 6.1 and 6.12); not when that
    /// device is gone (a PPP reconnect), nor without a flowtable the kernel
    /// may hold, nor once the objects carry the new device (Fable PK12T-F3).
    #[test]
    fn a_taken_over_name_waits_for_its_offload_objects() {
        let link = |index: u32, name: &str| crate::netlink::msg::ObservedLink {
            index,
            name: name.into(),
            up: true,
            lower_up: true,
            point_to_point: false,
            kind: None,
            ppp: false,
            mtu: None,
            stack: Default::default(),
            permanent_address: None,
        };
        let flowtable = |index: u32| nft::Flowtable {
            devices: vec!["lan".into(), "wana".into()],
            inputs: vec!["lan".into(), "wana".into()],
            families: vec![Family::V4],
            incarnations: [("lan".to_owned(), 2), ("wana".to_owned(), index)].into(),
        };
        let dev = crate::identify::Device {
            index: 9,
            name: "wana".into(),
            permanent_address: None,
        };
        let swapped: BTreeMap<u32, _> = [(2, link(2, "lan")), (5, link(5, "wanq")), (9, link(9, "wana"))].into();
        let recreated: BTreeMap<u32, _> = [(2, link(2, "lan")), (9, link(9, "wana"))].into();
        assert!(hooked_elsewhere(Some(&flowtable(5)), &dev, &swapped));
        assert!(
            !hooked_elsewhere(Some(&flowtable(5)), &dev, &recreated),
            "the old device is gone"
        );
        assert!(
            !hooked_elsewhere(Some(&flowtable(9)), &dev, &swapped),
            "re-created for it"
        );
        assert!(
            !hooked_elsewhere(None, &dev, &swapped),
            "no flowtable the kernel may hold"
        );
        let other = crate::identify::Device {
            name: "wanb".into(),
            ..dev
        };
        assert!(
            !hooked_elsewhere(Some(&flowtable(5)), &other, &swapped),
            "a name not listed"
        );
    }

    #[test]
    fn paths_without_their_assignment_wait_for_the_replacement() {
        let path = |uplink: u8, family| PathKey {
            uplink: UplinkId::new(uplink).expect("an uplink id"),
            family,
        };
        let a4 = (path(1, Family::V4), "wana".to_owned());
        let a6 = (path(1, Family::V6), "wana".to_owned());
        let b4 = (path(2, Family::V4), "wanb".to_owned());
        let applied: BTreeSet<Assignment> = [a4.clone(), b4.clone()].into();
        // Nothing known: nothing held back.
        assert!(unassigned(&applied, None).is_empty());
        assert!(unassigned(&applied, Some(&applied)).is_empty());
        // A family added to an uplink.
        let added: BTreeSet<Assignment> = [a4.clone(), a6, b4.clone()].into();
        assert_eq!(unassigned(&added, Some(&applied)), [path(1, Family::V6)].into());
        // An uplink moved to another interface by a reload.
        let moved: BTreeSet<Assignment> = [a4, (path(2, Family::V4), "wanc".to_owned())].into();
        assert_eq!(unassigned(&moved, Some(&applied)), [path(2, Family::V4)].into());
    }

    /// The answers of applied commands go through the findings' checked
    /// constructors: a failed step is published, not dropped.
    #[test]
    fn partial_answers_carry_their_failed_steps() {
        let step = FailedStep {
            kind: StepKind::Route,
            operation: "replace route".into(),
            errno: Some(22),
        };
        let body = |a: Answer| serde_json::from_slice::<serde_json::Value>(&a.body).unwrap();
        let reload = body(
            Pending::Reload {
                digest: None,
                findings: Vec::new(),
                handshakes: None,
                handshake_steps: Vec::new(),
            }
            .answer(None, vec![step.clone()]),
        );
        assert_eq!(reload["result"], "partial");
        crate::doc::testing::expect_code(&reload, Code::ApplyFailed);
        let drain = body(
            Pending::Drain {
                uplink: "a".into(),
                drained: true,
                left: Vec::new(),
            }
            .answer(None, vec![step]),
        );
        assert_eq!(
            (drain["result"].as_str(), drain["failed_steps"][0]["errno"].as_i64()),
            (Some("partial"), Some(22))
        );
        let applied = body(
            Pending::Reload {
                digest: None,
                findings: Vec::new(),
                handshakes: None,
                handshake_steps: Vec::new(),
            }
            .answer(Some(4), Vec::new()),
        );
        assert_eq!(
            (applied["result"].as_str(), applied["generation"].as_u64()),
            (Some("applied"), Some(4))
        );
    }

    /// FR-CFG-18 and FR-CFG-7: a file changed but not reloaded, an invalid
    /// or missing one, and a different file at the default path.
    #[test]
    fn the_file_on_disk_is_compared_with_the_running_configuration() {
        let file = |state| worker::ConfigFile {
            state,
            default_digest: None,
            forwarding: Vec::new(),
        };
        let codes = |f: Vec<Finding>| serde_json::to_value(f).unwrap();
        let p = "/etc/polywan/config.toml";
        let valid = file(worker::FileState::Valid("b".into()));
        assert!(file_findings(p, "a", &valid, false, "t").is_empty(), "not yet 60 s");
        crate::doc::testing::expect_code(
            &codes(file_findings(p, "a", &valid, true, "t")),
            Code::ConfigNotReloaded,
        );
        let invalid = file(worker::FileState::Invalid {
            digest: "b".into(),
            problem: "line 12: unknown key `prioriy`".into(),
        });
        let f = file_findings(p, "a", &invalid, true, "t");
        crate::doc::testing::expect_code(&codes(f.clone()), Code::ConfigFileInvalid);
        assert!(
            serde_json::to_value(&f).unwrap()[0]["detail"]
                .as_str()
                .unwrap()
                .starts_with(
                    "Fix /etc/polywan/config.toml (line 12: unknown key `prioriy`), or restore the running version"
                )
        );
        let missing = file(worker::FileState::Unreadable("No such file or directory".into()));
        crate::doc::testing::expect_code(
            &codes(file_findings(p, "a", &missing, true, "t")),
            Code::ConfigFileInvalid,
        );
        let mut other = file(worker::FileState::Valid("a".into()));
        other.default_digest = Some("c".into());
        let f = file_findings("/srv/polywan.toml", "a", &other, false, "t");
        crate::doc::testing::expect_code(&codes(f), Code::DefaultConfigDiffers);
        other.default_digest = Some("a".into());
        assert!(file_findings("/srv/polywan.toml", "a", &other, false, "t").is_empty());
    }

    /// FR-CFG-18: a file that stays invalid keeps its first time, with the
    /// problem and remedy observed now (an invalid file, then another
    /// problem, then the file removed).
    #[test]
    fn lasting_file_findings_keep_their_time_and_follow_the_file() {
        let file = |state| worker::ConfigFile {
            state,
            default_digest: None,
            forwarding: Vec::new(),
        };
        let p = "/etc/polywan/config.toml";
        let invalid = |problem: &str| {
            file(worker::FileState::Invalid {
                digest: "b".into(),
                problem: problem.into(),
            })
        };
        let first = file_findings(p, "a", &invalid("line 1: x"), true, "t1");
        let second = keep_since(&first, file_findings(p, "a", &invalid("line 2: y"), true, "t2"));
        assert_eq!(second[0].since(), "t1");
        let detail = |f: &[Finding]| {
            serde_json::to_value(f).unwrap()[0]["detail"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert!(detail(&second).contains("line 2: y"), "{}", detail(&second));
        let gone = file(worker::FileState::Unreadable("No such file or directory".into()));
        let third = keep_since(&second, file_findings(p, "a", &gone, true, "t3"));
        assert_eq!(third[0].since(), "t1");
        assert!(detail(&third).starts_with("Restore /etc/polywan/config.toml"));
    }

    /// AS-105, FR-GRP-1: the validation's warning about `user.slice` beside
    /// an `application` policy reaches `check-config` and `reload`'s
    /// answer, and is no status finding: in the status the code is the
    /// groups task's information, and its row has no warning there.
    #[test]
    fn as105_the_validations_warning_is_not_a_status_finding() {
        use crate::doc::{Channel, CheckSeverity};
        let group = || Object::group("application:org.chromium.Chromium");
        let d = Diagnostic::new(
            Code::GroupCoveredByUnit,
            CheckSeverity::Warning,
            group(),
            "policy",
            "browser can never apply: user.slice, selected by everyone, contains every user's applications and launches",
            "Narrow or remove \"everyone\". Why: a policy on a slice applies to everything that runs inside it.",
        );
        let file = std::path::Path::new("/etc/polywan/config.toml");
        for channel in [Channel::CheckConfig, Channel::Reload] {
            let f = d.finding(channel, file).expect("a warning of the check");
            crate::doc::testing::expect_code(&serde_json::to_value(&f).unwrap(), Code::GroupCoveredByUnit);
        }
        assert!(status_findings(std::slice::from_ref(&d)).is_empty());
        assert!(
            Finding::new(
                Code::GroupCoveredByUnit,
                Severity::Warning,
                group(),
                "s",
                "d",
                String::new()
            )
            .is_err(),
            "the row gives the status information only"
        );
        assert!(
            Finding::new(
                Code::GroupCoveredByUnit,
                Severity::Info,
                group(),
                "s",
                "d",
                String::new()
            )
            .is_ok()
        );
    }
}
