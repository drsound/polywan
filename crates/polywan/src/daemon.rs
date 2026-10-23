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
use crate::checks;
use crate::config::{self, Diagnostic, FirewallMode, OnShutdown, Resolved};
use crate::detect;
use crate::discover::{self, Discovered};
use crate::doc::answer::{DrainAnswer, FailedStep, ForgetAnswer, ReloadAnswer, StrategyWithoutCandidates};
use crate::doc::finding::logged;
use crate::doc::{
    Channel, CheckFinding, CheckSeverity, Code, ErrorCode, Finding, HealthState, Object, ObjectKind, ReloadResult,
    RepairedKind, SelectionReason, Severity, StepKind, WriteResult,
};
use crate::events::{self, Bus, EventBody, NewEvent};
use crate::external;
use crate::forwarding;
use crate::health::{self, Hysteresis, Machine, Reason, Round};
use crate::model::{Family, FieldValue, Number, PathKey, SelectionKey, UplinkId};
use crate::netlink::{Client, Message, Notification, Subscription, groups};
use crate::nft;
use crate::nftctl;
use crate::nftscan;
use crate::observer;
use crate::plan::{self, Input, Layout, PathInput};
use crate::probe;
use crate::quality;
use crate::reconcile::{self, DiffInput, Failure, FailureKind, Op};
use crate::sdnotify;
use crate::select;
use crate::state::{self, Checkpoint, Data, InstanceLock, Manifest, PathCheckpoint, StateDir};
use crate::status::{self, Status};
use crate::sysctl;
use crate::system::{Change, Scope, System};
use crate::worker::{self, Done, Io, Lanes, Lost, NftJob, PersistJob, SysctlScope};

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
    prober: Option<(probe::Spec, tokio::task::JoinHandle<()>)>,
    /// Samples of the last rounds of the current probing generation, their
    /// statistics, and whether a quality gate is violated (FR-PROBE-5).
    window: quality::Window,
    stats: quality::Stats,
    violating: bool,
    /// Since when an automatic IPv6 gateway is awaited on a usable link,
    /// and whether the FR-SYS-3 warning was given.
    gateway_wait: Option<(Instant, bool)>,
}

impl PathRuntime {
    fn new(discovered: Option<Discovered>, machine: Machine) -> PathRuntime {
        PathRuntime {
            discovered,
            machine,
            since_ms: now_ms(),
            generation: 0,
            prober: None,
            window: quality::Window::default(),
            stats: quality::Stats::default(),
            violating: false,
            gateway_wait: None,
        }
    }
}

/// FR-SYS-3: how long an IPv6 path waits for a discovered gateway, after
/// startup or after its link comes up, before the warning.
const GATEWAY_WARNING: Duration = Duration::from_secs(30);

/// [`GATEWAY_WARNING`], or the delay a scenario sets (test hooks).
fn gateway_warning() -> Duration {
    crate::test_hooks::gateway_warning(GATEWAY_WARNING)
}

/// Queued netlink notifications handled before the pass they lead to, a
/// bound that keeps the other events of the loop served.
const NOTIFICATION_BATCH: usize = 1000;

/// `first` and the items `queued` yields, at most `limit` in all, ending
/// with the first one that `ends` the batch; no item is taken beyond them.
fn batch<T>(first: T, mut queued: impl FnMut() -> Option<T>, limit: usize, ends: impl Fn(&T) -> bool) -> Vec<T> {
    let mut items = vec![first];
    while items.len() < limit
        && !items.last().is_some_and(&ends)
        && let Some(n) = queued()
    {
        items.push(n);
    }
    items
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

/// Retry state after a failed application (FR-REC-5).
struct Retry {
    at: Instant,
    backoff: Duration,
    /// What failed: the pending sysctls, or the operations of the pass.
    /// Only the same attempt waits for the backoff; a newer desired state
    /// supersedes it at once (FR-REC-5).
    attempt: String,
}

/// The attempt of a failed sysctl application.
const SYSCTL_ATTEMPT: &str = "sysctls";

/// FR-COEX-4 bookkeeping for one kind of artifact.
#[derive(Default)]
struct Ownership {
    removals: VecDeque<Instant>,
    conflict: bool,
    clean_reconciliations: u8,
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
    },
    /// A reload requested through the API: answered when it ends, with its
    /// errors or, once committed, when applied (FR-API-3).
    Reloading {
        reply: oneshot::Sender<Answer>,
        /// The digest the client read (FR-CFG-9).
        if_digest: Option<String>,
    },
    /// `forget KIND NAME` in the persistence lane (FR-MARK-4).
    Forgetting { seq: u64, reply: oneshot::Sender<Answer> },
    /// Applied when the applied generation reaches `target`, which the pass
    /// after the change sets (FR-REC-5).
    Applying {
        target: Option<u64>,
        since: Instant,
        /// The test hook step before the answer (AS-46).
        step: &'static str,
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
    /// validation (FR-CFG-8).
    Reload {
        digest: Option<String>,
        findings: Vec<CheckFinding>,
    },
}

impl Pending {
    /// The answer once applied in `generation`, or with the steps that
    /// failed: `partial`, status 200 (FR-API-3, FR-REC-5).
    fn answer(self, generation: Option<u64>, failed: Vec<FailedStep>) -> Answer {
        let partial = !failed.is_empty();
        match self {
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
            Pending::Reload { digest, mut findings } => {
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

/// How long a command waits for its application before it answers that
/// it is still pending (within the API's deadline, FR-API-4).
const COMMAND_WAIT: Duration = Duration::from_secs(8);

/// The settings of one scope and whether they are managed or only checked.
type SysctlJob = (Vec<sysctl::Setting>, bool);

/// The nftables transaction being applied by the nftables lane (IMPL-4).
struct NftFlight {
    seq: u64,
    table: Arc<nft::Table>,
    configured: BTreeSet<Assignment>,
    /// The operations of the pass that started it, for the retry of a
    /// failure (FR-REC-5).
    attempt: String,
    /// A table replacement (`Change::Replace`), which resets the counters
    /// and gives the structural baseline; an element transaction does
    /// neither (design D10).
    replace: bool,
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
}

impl NftFindings {
    fn all(&self) -> impl Iterator<Item = &Finding> {
        self.writers
            .iter()
            .chain(&self.external)
            .chain(&self.forwarding)
            .chain(&self.kill_switch)
    }
}

/// Replaces `old` with `new`, each lasting finding keeping its first time;
/// logs the findings that appear and those that clear. Returns whether
/// anything changed.
fn replace_findings(old: &mut Vec<Finding>, new: Vec<Finding>) -> bool {
    let new = keep_since(old, new);
    if new == *old {
        return false;
    }
    let same = |a: &Finding, b: &Finding| a.code() == b.code() && a.object() == b.object();
    for f in new.iter().filter(|f| !old.iter().any(|o| same(o, f))) {
        warn!("{} {}", f.code().as_str(), f.summary());
    }
    for f in old.iter().filter(|o| !new.iter().any(|f| same(o, f))) {
        info!("{} cleared: {}", f.code().as_str(), f.summary());
    }
    *old = new;
    true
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
    /// A reading of the counters is in flight; when the next one is due.
    counters_flight: Option<u64>,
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
    inspection: Option<u64>,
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
    /// and in a dry run.
    notifier: Option<sdnotify::Notifications>,
    /// The initial reconciliation attempt completed or reported a failure.
    attempted: bool,
    /// The `STATUS=` line of the latest snapshot.
    status_line: String,
    /// A notification found systemd's queue full: it is sent again then.
    notify_retry: Option<Instant>,
    hand_back: Option<(u64, String)>,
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
    bus: Bus,
    /// Events of the current step, emitted in order once it ends.
    pending_events: Vec<NewEvent>,
    status: watch::Sender<Arc<Status>>,
    status_dirty: bool,
    started: std::time::SystemTime,
    /// Kinds of artifacts a third party removed, reported as repaired once
    /// a pass leaves nothing to do (FR-COEX-3).
    repairs: BTreeSet<RepairedKind>,
    /// The totals of FR-MET-2, shared with the metrics' scrape.
    totals: Arc<Mutex<crate::metrics::Totals>>,
    /// The API listener manager; none in a dry run.
    api: Option<crate::api::Api>,
    /// The notification settings the notifiers follow (reloads change them).
    notify_config: watch::Sender<Arc<config::Notify>>,
    /// Stops the email notifier after its flush; it answers on the sender
    /// it receives.
    mail: Option<tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>>,
    command: Option<Active>,
    layout: Layout,
    scope: Scope,
    protocol: u8,
    client: Client,
    dumper: Client,
    system: System,
    state_dir: StateDir,
    manifest: Manifest,
    paths: BTreeMap<PathKey, PathRuntime>,
    active: BTreeMap<Family, BTreeSet<UplinkId>>,
    /// Every selection's outcome per family (§4.4, FR-SEL-5).
    selected: BTreeMap<(Number, Family), select::Selected>,
    drained: BTreeSet<UplinkId>,
    route_failed: BTreeMap<PathKey, String>,
    /// The table of the configuration and the observed snapshot (FR-FW-5).
    nft_table: Arc<nft::Table>,
    /// The table last applied and the assignments it holds.
    nft_applied: Option<(Arc<nft::Table>, BTreeSet<Assignment>)>,
    nft_listing: Option<nftctl::Listing>,
    nft_missing: bool,
    /// Configured paths that PolyWAN's table found at startup already assigns
    /// (warm adoption, FR-REC-8); `None` without such a table. The others
    /// were added while PolyWAN was stopped: like an addition by reload, they
    /// join the balancing and policy routes only after the replacement
    /// installs their assignments (FR-REC-3).
    nft_adopted: Option<BTreeSet<Assignment>>,
    retry: Option<Retry>,
    degraded: BTreeSet<&'static str>,
    ownership: BTreeMap<RepairedKind, Ownership>,
    /// Artifacts removed by a third party while immediate repairs of their
    /// kind are suspended (FR-COEX-4): re-created only by a full
    /// reconciliation.
    held_rules: Vec<crate::netlink::msg::ObservedRule>,
    held_routes: BTreeSet<(Family, u32)>,
    /// The next pass is part of a full reconciliation: no repair is held.
    full_pass: bool,
    /// A view was built from a dump still flagged as interrupted after its
    /// retries: a full resynchronisation is due soon (§12.2).
    resync_due: bool,
    /// Sysctls to apply before the next routes and rules (FR-REC-3), by
    /// interface (`None`: every setting); a failure is retried (FR-REC-5).
    sysctls_pending: BTreeSet<SysctlScope>,
    /// Interfaces whose settings failed, and their retries, each with its
    /// own backoff (FR-REC-5). An uplink whose interface has settings
    /// pending is not ready (FR-DISC-7).
    sysctls_failed: BTreeMap<String, String>,
    sysctl_retries: BTreeMap<String, Retry>,
    /// The last prober generation: unique across paths, so that a round of
    /// a removed and re-added uplink's old prober is never taken as current.
    probe_generation: u64,
    probe_tx: mpsc::Sender<probe::Report>,
    boot_id: String,
    dirty: bool,
    reread: BTreeSet<(Family, u32)>,
    /// Route expiries up to this instant have been handled by a re-read;
    /// a later one, even one already past, is still due (FR-DISC-5).
    expiry_checked: std::time::Instant,
    last_checkpoint: Instant,
}

const RECEIVE_BUFFER: usize = 4 << 20;

/// Delay of the full resynchronisation that follows a dump still flagged as
/// interrupted after its retries; it also bounds how often a kernel that
/// keeps interrupting dumps makes the daemon resynchronise.
const RESYNC_AFTER_INTERRUPTED: Duration = Duration::from_secs(1);

/// When a notification that found systemd's queue full is sent again.
const NOTIFY_RETRY: Duration = Duration::from_millis(200);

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

/// `path_state_changed` (FR-EV-1, FR-HEALTH-4).
fn path_event(uplink: &str, family: Family, t: health::Transition) -> NewEvent {
    let (from, to) = (state_name(t.from), state_name(t.to));
    NewEvent::new(
        EventBody::PathStateChanged {
            old: t.from.into(),
            new: t.to.into(),
            reason: t.reason.into(),
        },
        format!("uplink {uplink} {family}: {from} -> {to} ({})", t.reason),
    )
    .path(uplink, family)
}

/// `path_address_changed` (the source) or `path_gateway_changed`.
fn change_event(
    gateway: bool,
    uplink: &str,
    family: Family,
    old: Option<std::net::IpAddr>,
    new: Option<std::net::IpAddr>,
) -> NewEvent {
    let text = |a: Option<std::net::IpAddr>| a.map_or_else(|| "none".to_owned(), |a| a.to_string());
    let value = |a: Option<std::net::IpAddr>| a.map(|a| a.to_string());
    let (body, what) = if gateway {
        let (old, new, reason) = (value(old), value(new), None);
        (EventBody::PathGatewayChanged { old, new, reason }, "gateway")
    } else {
        (
            EventBody::PathAddressChanged {
                old: value(old),
                new: value(new),
            },
            "source",
        )
    };
    NewEvent::new(
        body,
        format!("uplink {uplink} {family}: {what} {} -> {}", text(old), text(new)),
    )
    .path(uplink, family)
}

/// The kind of a failed step (FR-REC-5).
fn step_kind(kind: FailureKind) -> StepKind {
    match kind {
        FailureKind::Route => StepKind::Route,
        FailureKind::Rule => StepKind::Rule,
        FailureKind::Nftables => StepKind::Nftables,
        FailureKind::Sysctl => StepKind::Sysctl,
    }
}

/// `apply_failed` (FR-REC-5): the operation, its kind, the errno and the
/// extended acknowledgement, nothing else of the diagnostic.
fn failure_event(op: &str, kind: FailureKind, errno: Option<i32>, extack: Option<&str>) -> NewEvent {
    let mut message = format!("{op} failed");
    if let Some(e) = errno {
        message += &format!(" (errno {e})");
    }
    if let Some(x) = extack {
        message += &format!(": {x}");
    }
    let body = EventBody::ApplyFailed {
        kind: step_kind(kind),
        operation: Some(op.to_owned()),
        errno,
        extack: extack.map(str::to_owned),
    };
    // The step's object: the artifact of its kind (FR-EV-1).
    NewEvent::new(body, message).object(Object::new(ObjectKind::Artifact, kind.as_str()))
}

/// `run`: startup (FR-REC-1, FR-REC-8, IMPL-6) and the event loop.
pub async fn run(opts: Options) -> Result<()> {
    let checked = config::load(&opts.config).map_err(|e| ConfigRefused(e.to_string()))?;
    // FR-CFG-8: the warnings of the file, in the startup log.
    for w in &checked.warnings {
        warn!("{} {w}", w.code.as_str());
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
    let mut findings = checks::kernel(&std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default());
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
        Some(InstanceLock::acquire(&opts.lock).with_context(|| format!("instance lock {}", opts.lock.display()))?)
    };
    let state_dir = if opts.dry_run {
        StateDir {
            path: checked.config.state_dir.clone(),
        }
    } else {
        StateDir::open(&checked.config.state_dir).context("state directory")?
    };
    // IMPL-6: the manifest is classified before anything else of the state
    // directory is touched; one this release does not recognise is never
    // interpreted, adopted, rewritten or removed, `--reset-state`
    // included.
    let manifest = state_dir.manifest().map_err(|e| unrecognised(&e))?;
    if opts.reset_state && !opts.dry_run {
        state_dir.reset().context("--reset-state")?;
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
    let subscription = Subscription::new(&groups::ALL, RECEIVE_BUFFER).context("netlink subscription")?;
    let client = Client::new().context("netlink socket")?;
    let dumper = Client::new().context("netlink socket")?;
    let layout = Layout::of(&cfg);
    let scope = Scope {
        polywan_tables: vec![layout.tables()],
        discovery_tables: cfg.routing.discovery_tables.clone(),
    };
    let observer::View { system, interrupted } = observer::full(&dumper, &scope)
        .await
        .map_err(|e| anyhow::anyhow!("initial dump: {e}"))?;

    let mut findings = system_findings(&system, &cfg).await;
    // FR-KS-1, FR-KS-6: startup continues.
    findings.extend(detect::unmanaged_egress(&cfg, &system));
    findings.extend(detect::kill_switch_families(&cfg, &system, false));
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

    let (probe_tx, probe_rx) = mpsc::channel(256);
    if !opts.dry_run {
        if rewrite_drain {
            state_dir.write_drain(&drain).context("writing the drain state")?;
        }
        // Write-ahead (IMPL-5, FR-REC-1 step 1): before any mutation.
        manifest
            .bind(&cfg)
            .map_err(|e| anyhow::anyhow!("binding the configuration: {e}"))?;
        state_dir.write_manifest(&manifest).context("writing the manifest")?;
        // The runtime record of this run's state directory (IMPL-5).
        // A record that cannot be written is removed, so that check-config
        // never compares with an earlier run's directory.
        let runtime_dir = state::runtime_dir(&opts.lock);
        if let Err(e) = state::write_state_dir_record(runtime_dir, &cfg.state_dir) {
            let removed = state::remove_state_dir_record(runtime_dir);
            warn!(
                "{e}: online check-config cannot compare state_dir with this run's{}",
                removed
                    .err()
                    .map(|e| format!(" (and the earlier record is still there: {e})"))
                    .unwrap_or_default()
            );
        }
    }
    let io = Io::start().context("starting the I/O thread")?;
    let (lanes, done_rx) = Lanes::start(&io, state_dir.clone(), manifest.clone());
    // The notifiers and the API run on the I/O runtime too.
    let io_handle = io.handle().clone();
    let mut d = Daemon {
        config_path: opts.config.clone(),
        io: Some(io),
        lanes,
        seq: 0,
        nft_flight: None,
        inspection: None,
        sysctls_flight: BTreeMap::new(),
        sysctls_applied: BTreeMap::new(),
        installing: true,
        notifier: None,
        attempted: false,
        status_line: String::new(),
        notify_retry: None,
        hand_back: None,
        config_findings: status_findings(&config_warnings),
        file_differs_since: None,
        file_findings: Vec::new(),
        nft_findings: NftFindings {
            writers: writer_findings(&findings, &events::rfc3339(std::time::SystemTime::now())),
            ..NftFindings::default()
        },
        forward_watch: forwarding::Watch::default(),
        forward_chains: nftscan::ForwardChains::default(),
        rejections: detect::Rejections::default(),
        counters_flight: None,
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
        bus: Bus::new(events::instance_id()),
        pending_events: Vec::new(),
        status: watch::channel(Arc::new(Status::default())).0,
        status_dirty: true,
        started: std::time::SystemTime::now(),
        repairs: BTreeSet::new(),
        totals: Arc::default(),
        api: None,
        notify_config: watch::channel(Arc::new(cfg.notify.clone())).0,
        mail: None,
        command: None,
        protocol: cfg.routing.route_protocol,
        layout,
        scope,
        client,
        dumper,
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
        nft_table: nft_table(&cfg),
        nft_applied: None,
        nft_listing: None,
        nft_missing: false,
        nft_adopted: None,
        retry: None,
        degraded: BTreeSet::new(),
        ownership: BTreeMap::new(),
        held_rules: Vec::new(),
        held_routes: BTreeSet::new(),
        full_pass: false,
        sysctls_pending: BTreeSet::new(),
        sysctls_failed: BTreeMap::new(),
        sysctl_retries: BTreeMap::new(),
        probe_generation: 0,
        probe_tx,
        boot_id: state::boot_id().unwrap_or_default(),
        dirty: true,
        reread: BTreeSet::new(),
        expiry_checked: std::time::Instant::now(),
        last_checkpoint: Instant::now(),
        cfg,
    };
    if opts.dry_run {
        return d.dry_run();
    }
    d.notifier = sdnotify::Notifier::from_env().map(sdnotify::Notifications::new);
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
    io_handle.spawn(crate::hooks::notifier(
        hook_events,
        d.notify_config.subscribe(),
        Arc::clone(&hook_slots),
        Arc::clone(&failures),
    ));
    // FR-MAIL-2: the email queue receives the selected types only.
    let mail_events = d.bus.add_notifier(email, crate::mail::QUEUE, crate::mail::QUEUE_BYTES);
    d.bus.select("email", Some(email_selection(&d.cfg)));
    d.totals().events_dropped = d.bus.dropped();
    // FR-MAIL-3: notification tests take the notifier's sendmail turn.
    let sendmail = crate::mail::Sendmail::default();
    let mail_times = crate::test_hooks::mail_times(crate::mail::Times::default());
    let (stop_mail, mail_stop) = tokio::sync::oneshot::channel();
    io_handle.spawn(crate::mail::notifier(
        mail_events,
        d.notify_config.subscribe(),
        mail_stop,
        crate::mail::Mail::new(
            d.bus.instance().to_owned(),
            mail_times,
            Arc::clone(&failures),
            sendmail.clone(),
        ),
    ));
    let shared = crate::api::Shared {
        status: d.status.subscribe(),
        ring: d.bus.ring(),
        latest: d.bus.subscribe(),
        started: std::time::Instant::now(),
        orders,
        tester: Arc::new(crate::notifytest::Tester::new(
            d.notify_config.subscribe(),
            crate::notifytest::Channels {
                sendmail,
                slots: hook_slots,
                instance: d.bus.instance().to_owned(),
                times: mail_times,
            },
        )),
        failures,
        totals: Arc::clone(&d.totals),
    };
    d.mail = Some(stop_mail);
    let api = crate::api::Api::start(&io_handle, endpoints, runtime_dir, shared)
        .await
        .map_err(|e| anyhow::anyhow!("api: {e}"))?;
    d.api = Some(api);
    // Applied by the first pass, with the failure handling of any other
    // (FR-REC-3, FR-REC-5).
    d.sysctls_pending.extend(d.sysctl_scopes());
    d.load_checkpoint();
    if d.cfg.firewall.mode == FirewallMode::Managed
        && let Ok(Some(listing)) = nftctl::table(&d.cfg.firewall.nft_path).await
    {
        // The assignments the table has.
        let mask = d.cfg.routing.fwmark_mask;
        d.nft_adopted = Some(
            d.assignments()
                .into_iter()
                .filter(|(k, interface)| {
                    nftctl::assigns(
                        &listing.structure,
                        k.family.key(),
                        interface,
                        mask.encode(FieldValue::path(k.uplink)),
                    )
                })
                .collect(),
        );
    }
    let listing = nftctl::table(&d.cfg.firewall.nft_path).await;
    d.check_nft(listing);
    d.refresh_kill_switch();
    info!(
        uplinks = d.cfg.uplinks.len(),
        mode = ?d.cfg.firewall.mode,
        "polywan {} started",
        env!("CARGO_PKG_VERSION")
    );
    d.pending_events.push(NewEvent::new(
        EventBody::daemon_started(),
        format!("polywan {} started", env!("CARGO_PKG_VERSION")),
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
    d.event_loop(subscription, probe_rx, done_rx, orders_rx).await
}

/// The table of a configuration on the system as observed (FR-FW-5): the
/// configured names until package 12 follows `permanent_mac`, the runtime
/// sets' elements from package 9.
fn nft_table(cfg: &Resolved) -> Arc<nft::Table> {
    Arc::new(nft::generate(cfg, &nft::Snapshot::from_config(cfg)))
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
    match state::pins_exist(Path::new(state::PIN_DIR)) {
        Ok(false) => {}
        Ok(true) => found.push(format!("pinned group links exist under {}", state::PIN_DIR)),
        Err(e) => found.push(format!("{} cannot be listed: {e}", state::PIN_DIR)),
    }
    let mut f = checks::Findings::default();
    if !found.is_empty() {
        f.error(
            Code::StateUnrecognised,
            Object::daemon(),
            format!(
                "there is no manifest, and PolyWAN objects are never adopted without the manifest that binds their numbers: {}. {}",
                found.join("; "),
                state::clean_start_without_manifest()
            ),
        );
    }
    f
}

/// The event types the email queue admits: none without email (FR-MAIL-2).
fn email_selection(cfg: &Resolved) -> Vec<String> {
    cfg.notify.email.as_ref().map(|e| e.events.clone()).unwrap_or_default()
}

/// The system checks of online `check-config` (§9, FR-CFG-8) on a
/// configuration whose trust and accounts passed: those of startup (the
/// orphan check too, `without_manifest`) and the flowtable inspection
/// that a reload requires.
pub async fn check_system(cfg: &Resolved, without_manifest: bool) -> Result<checks::Findings> {
    let mut f = checks::kernel(&std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default());
    if cfg.firewall.mode == FirewallMode::Managed {
        let v = nftctl::run(&cfg.firewall.nft_path, &["--version"], None)
            .await
            .unwrap_or_default();
        f.extend(checks::nftables(&v));
    }
    let layout = Layout::of(cfg);
    let scope = Scope {
        polywan_tables: vec![layout.tables()],
        discovery_tables: cfg.routing.discovery_tables.clone(),
    };
    let client = Client::new().context("netlink socket")?;
    let system = observer::full(&client, &scope)
        .await
        .map_err(|e| anyhow::anyhow!("dump: {e}"))?
        .system;
    f.extend(system_findings(&system, cfg).await);
    if without_manifest {
        f.extend(orphaned(&system, layout, cfg).await);
    }
    // The flowtable inspection of a reload, which refuses when it fails;
    // its findings once, also when the ruleset's inspection above failed.
    match nftctl::flowtables(&cfg.firewall.nft_path).await {
        Ok(r) => {
            for d in checks::flowtables(&r, cfg).items {
                if !f.items.contains(&d) {
                    f.items.push(d);
                }
            }
        }
        Err(e) => f.items.push(Diagnostic::invalid(
            None,
            "",
            format!("cannot inspect the flowtables: {e}"),
        )),
    }
    f.extend(checks::unmanaged_family(
        &cfg.config,
        &system,
        &checks::forwarding(sysctl::read),
    ));
    // FR-KS-1, FR-KS-6 and FR-POL-6's lists (design D13).
    f.extend(detect::unmanaged_egress(cfg, &system));
    f.extend(detect::kill_switch_families(cfg, &system, true));
    f.extend(detect::lost_destinations(cfg, &system));
    f.extend(detect::shadowed(cfg, &system));
    // FR-FW-2: the loaded table against the derivation.
    if cfg.firewall.mode == FirewallMode::External
        && let Ok(Some(l)) = nftctl::table(&cfg.firewall.nft_path).await
    {
        let snapshot = nft::Snapshot::from_config(cfg);
        let table = nft::generate(cfg, &snapshot);
        let transports = nftctl::element_drift(&table, &l.elements, now_ms())
            .iter()
            .any(|s| s.starts_with("transport_"));
        let found = external::compare(cfg, &snapshot, &table, &l.structure, transports);
        if !found.is_empty() {
            f.warning(
                Code::ExternalRulesetMismatch,
                Object::daemon(),
                format!("{}. {}", external::SUMMARY, external::detail(&found)),
            );
        }
    }
    for d in sysctl::differences(&sysctl::desired(cfg), sysctl::read)? {
        let what = if cfg.routing.manage_sysctls {
            "will be set to"
        } else {
            "should be"
        };
        f.warning(
            Code::SysctlDiffers,
            Object::setting(&d.setting.display().to_string()),
            format!(
                "{} is {} and {what} {}",
                d.setting.display(),
                d.current,
                d.setting.value
            ),
        );
    }
    Ok(f)
}

/// The checks of the observed system that startup and `check-config`
/// share: routing, downlinks, probe targets, sysctls, networkd and the
/// nftables ruleset.
async fn system_findings(system: &System, cfg: &Resolved) -> checks::Findings {
    let layout = Layout::of(cfg);
    let families: Vec<(Family, u32)> = Family::ALL
        .into_iter()
        .filter_map(|f| {
            let ids = cfg.uplinks.iter().filter(|u| u.path(f).is_some()).map(|u| u.id);
            Some((f, layout.lowest_required(ids)?))
        })
        .collect();
    let mut f = checks::routing(system, layout, cfg.routing.route_protocol, &families);
    f.extend(checks::downlinks(system, cfg));
    f.extend(checks::targets(&checks::local_addresses(system), cfg));
    f.extend(checks::accept_ra(cfg, sysctl::read));
    if checks::networkd_running() {
        f.extend(checks::networkd(Path::new("/")));
    }
    match nftctl::ruleset(&cfg.firewall.nft_path).await {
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
                        .is_some_and(|l| cfg.downlinks.contains(&l.name))
                })
                .filter_map(|a| ipnet::IpNet::new(a.address, a.prefix_len).ok().map(|n| n.trunc()))
                .collect();
            f.extend(checks::ruleset(&r, cfg, &downlinks));
        }
        Err(e) => f.notes.push(format!("cannot inspect the nftables ruleset: {e}")),
    }
    f
}

/// The findings of a configuration's validation that the status shows
/// (FR-API-8's S).
fn status_findings(warnings: &[Diagnostic]) -> Vec<Finding> {
    let since = events::rfc3339(std::time::SystemTime::now());
    warnings
        .iter()
        .filter(|w| w.code.meta().appears.status)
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

/// How long the file on disk may differ from the running configuration
/// before the status says so (FR-CFG-18).
const FILE_CHANGED_AFTER: Duration = Duration::from_secs(60);

fn report(f: &checks::Findings) -> Result<()> {
    for w in f.items.iter().filter(|d| !d.is_error()) {
        warn!("{} {w}", w.code.as_str());
    }
    for n in &f.notes {
        warn!("{n}");
    }
    if f.has_errors() {
        bail!("{}", f.errors().join("\n"));
    }
    Ok(())
}

impl Daemon {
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
        self.paths.retain(|k, p| {
            let kept = keep(k);
            if !kept && let Some((_, h)) = p.prober.take() {
                h.abort();
            }
            kept
        });
    }

    /// IMPL-6: an unreadable checkpoint is ignored and every path starts
    /// cold (FR-HEALTH-1).
    fn load_checkpoint(&mut self) {
        let structure: state::RecordedStructure = self.cfg.structural().into();
        let checkpoint = match self.state_dir.checkpoint() {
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
        let discovered = discover::discover(&self.cfg, &self.system, self.protocol);
        for (key, d) in discovered {
            if d.group_only {
                self.warn_group_only(key);
            }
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
    fn check_nft(&mut self, listing: std::result::Result<Option<nftctl::Listing>, String>) {
        if self.cfg.firewall.mode == FirewallMode::External {
            match listing {
                Ok(Some(l)) => {
                    self.recover("external_ruleset_missing");
                    self.compare_external(&l);
                }
                Ok(None) => {
                    // Only the missing table is reported (FR-REC-8).
                    if replace_findings(&mut self.nft_findings.external, Vec::new()) {
                        self.status_dirty = true;
                    }
                    self.recover("external_ruleset_mismatch");
                    if !self.degraded.contains("external_ruleset_missing") {
                        self.degrade("external_ruleset_missing");
                        warn!(
                            "external firewall mode: table inet {} is missing; load `export-nft` output",
                            nft::TABLE
                        );
                    }
                }
                Err(e) => warn!("nftables listing failed: {e}"),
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
                        l.structure != recorded.structure
                            || applied
                                .as_ref()
                                .is_some_and(|(t, _)| !nftctl::element_drift(t, &l.elements, now).is_empty())
                    }
                    (Some(_), None, _) => false,
                };
                if differs && self.nft_applied.is_some() {
                    warn!("the nftables table is missing or was changed by a third party; it will be replaced");
                    self.count_removal(RepairedKind::Nftables);
                }
                self.nft_missing = differs || self.nft_listing.is_none();
            }
            Err(e) => warn!("nftables listing failed: {e}"),
        }
    }

    /// Adds a degradation reason; `status_degraded` on the overall
    /// transition (FR-EV-1, FR-API-2).
    fn degrade(&mut self, reason: &'static str) {
        let was_ok = self.degraded.is_empty();
        if self.degraded.insert(reason) && was_ok {
            warn!(reason, "status_degraded");
            self.pending_events.push(NewEvent::new(
                EventBody::StatusDegraded {
                    new: vec![reason.to_owned()],
                },
                format!("status degraded ({reason})"),
            ));
        }
        self.status_dirty = true;
    }

    /// Clears a degradation reason; `status_recovered` only when no other
    /// reason remains.
    fn recover(&mut self, reason: &'static str) {
        if self.degraded.remove(reason) && self.degraded.is_empty() {
            info!(reason, "status_recovered");
            self.pending_events.push(NewEvent::new(
                EventBody::StatusRecovered { new: Vec::new() },
                format!("status ok ({reason} cleared)"),
            ));
        }
        self.status_dirty = true;
    }

    /// The `flow_offload` reason from a flowtable listing, against the
    /// running configuration.
    fn record_flowtables(&mut self, listing: &std::result::Result<serde_json::Value, String>) {
        match listing {
            Ok(r) => {
                let found = checks::flowtables(r, &self.cfg);
                if !found.has_errors() {
                    self.recover("flow_offload");
                } else {
                    for e in found.errors() {
                        error!("{e}");
                    }
                    self.degrade("flow_offload");
                }
            }
            // A failed inspection is reported and never clears the reason.
            Err(e) => error!("flowtable inspection failed: {e}"),
        }
    }

    /// External mode's comparison of the loaded table with the derivation
    /// (FR-FW-2, FR-KS-8, design D11).
    fn compare_external(&mut self, l: &nftctl::Listing) {
        // Package 9 gives the snapshot the derived transports (the export
        // writes them); until then no overlay is configured here.
        let snapshot = nft::Snapshot::from_config(&self.cfg);
        let transports = nftctl::element_drift(&self.nft_table, &l.elements, now_ms())
            .iter()
            .any(|s| s.starts_with("transport_"));
        let found = external::compare(&self.cfg, &snapshot, &self.nft_table, &l.structure, transports);
        let since = events::rfc3339(std::time::SystemTime::now());
        let findings: Vec<Finding> = if found.is_empty() {
            self.recover("external_ruleset_mismatch");
            Vec::new()
        } else {
            self.degrade("external_ruleset_mismatch");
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
        if replace_findings(&mut self.nft_findings.external, findings) {
            self.status_dirty = true;
        }
    }

    /// Other software's writers of PolyWAN's labels and marks, from a
    /// ruleset listing (FR-CT-6, FR-ROUTE-10); a failed listing keeps
    /// what is shown.
    fn record_writers(&mut self, ruleset: &std::result::Result<serde_json::Value, String>) {
        match ruleset {
            Ok(r) => {
                let since = events::rfc3339(std::time::SystemTime::now());
                let found = writer_findings(&checks::writers(r, &self.cfg), &since);
                if replace_findings(&mut self.nft_findings.writers, found) {
                    self.status_dirty = true;
                }
            }
            Err(e) => warn!("nftables ruleset listing failed: {e}"),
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
        let seq = self.next_seq();
        let job = NftJob::Counters {
            seq,
            nft: self.cfg.firewall.nft_path.clone(),
            chains: self.forward_watch.suspect(),
        };
        match self.lanes.nft(job) {
            Ok(()) => self.counters_flight = Some(seq),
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
        if self.counters_flight.take_if(|s| *s == seq).is_none() {
            return;
        }
        match chains {
            Some(Ok(c)) => self.forward_chains = nftscan::forward_chains(&c),
            Some(Err(e)) => debug!("nftables chains listing failed: {e}"),
            None => {}
        }
        let packets = match counters {
            Ok(v) => forwarding::packets(&v),
            // No table yet, or one being replaced: the next reading.
            Err(e) => return debug!("nftables counters listing failed: {e}"),
        };
        let now = now_ms();
        let paths = &self.paths;
        let up = |f: Family| {
            paths
                .iter()
                .any(|(k, p)| k.family == f && p.machine.state() == health::State::Up)
        };
        self.forward_watch.read(now, &forwarding::counts(&packets), up);
        self.rejections.read(now, &packets);
        self.refresh_forwarding();
        self.refresh_kill_switch();
    }

    /// FR-FW-7's findings from the watch's state.
    fn refresh_forwarding(&mut self) {
        let since = events::rfc3339(std::time::SystemTime::now());
        let findings: Vec<Finding> = self
            .forward_watch
            .raised()
            .filter_map(|(k, family)| {
                let name = self.cfg.downlinks.get(k)?;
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
        if replace_findings(&mut self.nft_findings.forwarding, findings) {
            self.status_dirty = true;
        }
    }

    /// The kill switch's detections on the system as observed (FR-KS-1,
    /// FR-KS-6), the latter with the rejections of the last 10 minutes.
    fn refresh_kill_switch(&mut self) {
        let since = events::rfc3339(std::time::SystemTime::now());
        let mut findings: Vec<Finding> = detect::unmanaged_egress(&self.cfg, &self.system)
            .items
            .iter()
            .filter_map(|d| d.status_finding(&since))
            .collect();
        let now = now_ms();
        let rejections = &self.rejections;
        let families = detect::unmanaged_families(&self.cfg, &self.system, |id, f| rejections.recent(now, id, f));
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
        if families.is_empty() {
            self.recover("kill_switch_unmanaged_family");
        } else {
            self.degrade("kill_switch_unmanaged_family");
        }
        if replace_findings(&mut self.nft_findings.kill_switch, findings) {
            self.status_dirty = true;
        }
    }

    fn count_removal(&mut self, kind: RepairedKind) {
        self.repairs.insert(kind);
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
        if o.removals.len() > 3 && !o.conflict {
            o.conflict = true;
            self.degrade("ownership_conflict");
            warn!(
                kind = kind.as_str(),
                "artifacts removed by a third party more than 3 times in 5 minutes: immediate repairs stop (FR-COEX-4)"
            );
        }
    }

    fn immediate_repairs(&self, kind: RepairedKind) -> bool {
        !self.ownership.get(&kind).is_some_and(|o| o.conflict)
    }

    /// FR-DISC-3: a path whose only candidate routes use nexthop groups.
    fn warn_group_only(&self, key: PathKey) {
        let u = self.cfg.uplink(key.uplink).expect("configured");
        warn!(
            uplink = %u.name,
            family = %key.family,
            "the only default routes on {} use a nexthop group, which PolyWAN does not use: the path is not ready; configure a static gateway (FR-DISC-3)",
            u.interface
        );
    }

    /// Notification handling (§12.2, FR-COEX-3).
    fn notification(&mut self, message: Message, port: u32, flags: u16) {
        let message = match message {
            Message::Route(m) => m,
            other => {
                self.nexthop_notification(&other);
                return;
            }
        };
        let removed_rule = match &message {
            RouteNetlinkMessage::DelRule(r) => crate::netlink::msg::ObservedRule::parse(r)
                .filter(|o| o.protocol == self.protocol && self.layout.priorities().contains(&o.priority)),
            _ => None,
        };
        let mut removed_route = None;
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
                        if deleted && r.protocol == self.protocol && self.layout.tables().contains(&r.table) {
                            removed_route = Some((r.family, r.table));
                        }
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
        let third_party = port != 0 && port != self.client.port();
        if third_party && let Some(r) = removed_rule {
            warn!(
                kind = "rules",
                port,
                priority = r.priority,
                "PolyWAN artifact removed by a third party"
            );
            self.count_removal(RepairedKind::Rule);
            if !self.immediate_repairs(RepairedKind::Rule) {
                self.held_rules.push(r);
            }
        }
        if third_party && let Some(key) = removed_route {
            warn!(
                kind = "routes",
                port,
                table = key.1,
                "PolyWAN artifact removed by a third party"
            );
            self.count_removal(RepairedKind::Route);
            if !self.immediate_repairs(RepairedKind::Route) {
                self.held_routes.insert(key);
            }
        }
        match change {
            Change::Link(i) | Change::Address(i) => {
                if let Some(u) = self.uplink_on(i) {
                    for f in Family::ALL {
                        self.reread.insert((f, self.layout.balancing_table()));
                        self.reread.insert((f, self.layout.path_table(u)));
                        for t in &self.cfg.routing.discovery_tables {
                            self.reread.insert((f, *t));
                        }
                    }
                    if matches!(change, Change::Link(_))
                        && let Some(up) = self.cfg.uplink(u)
                    {
                        // A new incarnation of the interface gets its
                        // settings at once, not after the old one's backoff.
                        // A job in flight wrote to the old incarnation: its
                        // completion no longer counts.
                        let scope = SysctlScope::Interface(up.interface.clone());
                        self.sysctls_applied.remove(&scope);
                        self.sysctls_flight.remove(&scope);
                        self.sysctls_pending.insert(scope);
                        self.sysctl_retries.remove(&up.interface);
                    }
                }
                self.dirty = true;
            }
            Change::Route { .. } | Change::Rule { .. } | Change::Nexthop { .. } => self.dirty = true,
            Change::None => {}
        }
    }

    /// Router Advertisements arrived on an interface (the listener of
    /// `ra.rs`, which sees every one; `RTM_NEWPREFIX` would cover only those
    /// with prefix information). FR-DISC-5: they may have refreshed or shortened
    /// the lifetime of the default routes it installed on the interface
    /// without a route notification; their creation and their deletion by a
    /// zero lifetime are notified. A route of the kernel's Router
    /// Advertisement protocol counts even without a known expiry: a read
    /// within a clock tick of the expiry shows none.
    fn router_advertisement(&mut self, i: u32) {
        if self.uplink_on(i).is_none() {
            return;
        }
        let ra = u8::from(netlink_packet_route::route::RouteProtocol::Ra);
        let tables: BTreeSet<(Family, u32)> = self
            .discovery_defaults()
            .filter(|r| {
                r.family == Family::V6
                    && (r.expires_at.is_some() || r.protocol == ra)
                    && r.nexthops.iter().any(|h| h.ifindex == i)
            })
            .map(|r| (r.family, r.table))
            .collect();
        if !tables.is_empty() {
            debug!(
                ifindex = i,
                ?tables,
                "router advertisement: re-reading the tables of its routes"
            );
            self.reread.extend(tables);
            self.dirty = true;
        }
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
            Message::Route(_) | Message::GetNexthops => return,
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

    /// The default routes of the discovery tables, which make paths ready.
    fn discovery_defaults(&self) -> impl Iterator<Item = &crate::netlink::msg::ObservedRoute> {
        self.system.routes.values().filter(|r| {
            r.is_default() && r.protocol != self.protocol && self.cfg.routing.discovery_tables.contains(&r.table)
        })
    }

    /// The next expiry of a discovery-table default route (Router
    /// Advertisements) not handled yet, possibly already past: the kernel
    /// collects an expired route without a notification.
    fn next_expiry(&self) -> Option<Instant> {
        // Just after the expiry: the re-read then shows it past.
        self.discovery_defaults()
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
            .discovery_defaults()
            .filter(|r| r.expires_at.is_some_and(|t| t > self.expiry_checked) && r.expired(now))
            .map(|r| (r.family, r.table))
            .collect();
        if !tables.is_empty() {
            debug!(?tables, "re-reading the tables of expired routes");
            self.reread.extend(tables);
        }
        self.expiry_checked = now;
    }

    /// The uplink on an interface, also after the interface is gone.
    fn uplink_on(&self, ifindex: u32) -> Option<UplinkId> {
        let name = self.system.links.get(&ifindex).map(|l| l.name.as_str());
        self.cfg
            .uplinks
            .iter()
            .find(|u| {
                name == Some(u.interface.as_str())
                    || self.paths.iter().any(|(k, p)| {
                        k.uplink == u.id && p.discovered.as_ref().and_then(|d| d.ifindex) == Some(ifindex)
                    })
            })
            .map(|u| u.id)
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
            probe::Report::Round(r) => {
                // Rounds already queued when their prober was replaced, or
                // when a reload removed the uplink and its paths.
                if self.paths.get(&r.path).is_none_or(|p| p.generation != r.generation) {
                    debug!("discarding a round of an older generation (FR-PROBE-3)");
                    return;
                }
                let h = self.hysteresis(r.path.uplink);
                let Some(health) = self.cfg.uplink(r.path.uplink).map(|u| &u.health) else {
                    return;
                };
                self.status_dirty = true;
                {
                    let mut totals = self.totals();
                    for sample in &r.samples {
                        let [ok, lost] = crate::metrics::PROBE_RESULTS;
                        let result = if sample.rtt.is_some() { ok } else { lost };
                        let key = (r.path.uplink, r.path.family, sample.target, result);
                        crate::metrics::Totals::count(&mut totals.probe_samples, key);
                    }
                }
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
                if let Some(t) = p.machine.round(round, h) {
                    self.transitioned(r.path, t);
                    self.dirty = true;
                    self.write_checkpoint();
                }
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
                        // Gateway retention's producer is FR-DISC-3's
                        // (implementation package 12).
                        last_gateway: None,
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
    fn start_order(&mut self, Order { action, reply }: Order) {
        // Its client gave up waiting (it was told the command may still
        // complete): a stale change is not applied.
        if reply.is_closed() {
            info!(?action, "a command whose client stopped waiting is dropped");
            return;
        }
        match action {
            Action::Drain { uplink, force } => self.start_drain(&uplink, true, force, reply),
            Action::Undrain { uplink } => self.start_drain(&uplink, false, false, reply),
            Action::Reload { if_digest } => {
                self.command = Some(Active::Reloading { reply, if_digest });
                self.start_reload();
            }
            Action::Forget { kind, name } => self.start_forget(kind, name, reply),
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
    fn start_drain(&mut self, name: &str, drain: bool, force: bool, reply: oneshot::Sender<Answer>) {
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
                        "{name} is the last {} candidate of the lines with a priority; draining it needs force (FR-SEL-4)",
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
    fn start_forget(&mut self, kind: config::BindingKind, name: String, reply: oneshot::Sender<Answer>) {
        let seq = self.next_seq();
        match self.lanes.persist(PersistJob::Forget {
            seq,
            kind,
            name,
            config: Arc::clone(&self.cfg.config),
        }) {
            Ok(()) => self.command = Some(Active::Forgetting { seq, reply }),
            Err(Lost::Full) => {
                let _ = reply.send(Answer::error(ErrorCode::Busy, "the state directory is busy; not taken"));
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn forgotten(&mut self, seq: u64, result: std::result::Result<ForgetAnswer, (ErrorCode, String)>) {
        let Some(Active::Forgetting { reply, .. }) = self
            .command
            .take_if(|c| matches!(c, Active::Forgetting { seq: s, .. } if *s == seq))
        else {
            return;
        };
        let answer = match result {
            Ok(a) => {
                info!(kind = a.kind.word(), name = %a.name, number = a.number, result = a.result.as_str(), reason = a.reason.as_deref().unwrap_or(""), "forget");
                Answer::json(StatusCode::OK, &a)
            }
            Err((code, e)) => Answer::error(code, e),
        };
        let _ = reply.send(answer);
        // A pending clear is a finding of the status (FR-MARK-4).
        self.status_dirty = true;
        self.intent_written();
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
        info!(uplink = %name, "{}", body.type_str());
        self.pending_events
            .push(NewEvent::new(body, format!("uplink {name} {verb}")).uplink(&name));
        self.dirty = true;
        self.command = Some(Active::Applying {
            target: None,
            since: Instant::now(),
            step: if drain { "respond drain" } else { "respond undrain" },
            answer: Pending::Drain {
                uplink: name.clone(),
                drained: drain,
                left,
            },
            reply,
        });
        self.intent_written();
    }

    /// Answers the command in progress once applied, or once it waited too
    /// long.
    fn check_command(&mut self) {
        let Some(Active::Applying { target, since, .. }) = &self.command else {
            return;
        };
        let applied = target.is_some_and(|t| self.applied_generation >= t);
        if !applied && since.elapsed() < COMMAND_WAIT {
            return;
        }
        let Some(Active::Applying {
            target,
            step,
            answer,
            reply,
            ..
        }) = self.command.take()
        else {
            return;
        };
        let answer = if applied {
            // AS-46: a crash can be injected right before the answer.
            let _ = crate::test_hooks::step(step);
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

    /// A health transition of a path: its since, the log line, the event and
    /// its total (FR-MET-2).
    fn transitioned(&mut self, key: PathKey, t: health::Transition) {
        if let Some(p) = self.paths.get_mut(&key) {
            p.since_ms = now_ms();
        }
        info!(uplink = key.uplink.get(), family = %key.family, from = ?t.from, to = ?t.to, reason = %t.reason, "path state changed");
        crate::metrics::Totals::count(
            &mut self.totals().transitions,
            (key.uplink, key.family, HealthState::from(t.to)),
        );
        if let Some(u) = self.cfg.uplink(key.uplink) {
            self.pending_events.push(path_event(&u.name, key.family, t));
        }
    }

    /// Emits the events of the step in order, then publishes the status.
    fn flush_events(&mut self) {
        if !self.pending_events.is_empty() {
            for e in std::mem::take(&mut self.pending_events) {
                self.bus.emit(e);
            }
            self.totals().events_dropped = self.bus.dropped();
            self.status_dirty = true;
        }
        if std::mem::take(&mut self.status_dirty) {
            let s = Arc::new(self.snapshot());
            if self.notifier.is_some() {
                self.status_line = s.summary();
            }
            self.status.send_replace(s);
        }
    }

    /// IMPL-10: `READY=1` once the listeners are open and the initial
    /// reconciliation attempt completed or reported a failure, nothing of
    /// it in flight; `STATUS=` when the summary changes.
    fn notify_systemd(&mut self) {
        let Some(n) = self.notifier.as_mut() else {
            return;
        };
        let ready = self.attempted
            && !self.installing
            && self.nft_flight.is_none()
            && self.hand_back.is_none()
            && self.sysctls_flight.is_empty();
        let pending = n.update(ready, &self.status_line);
        self.notify_retry = pending.then(|| Instant::now() + NOTIFY_RETRY);
    }

    /// The status of FR-API-2.
    fn snapshot(&self) -> Status {
        let wall = std::time::SystemTime::now();
        let boot_now = now_ms();
        let since = |ms: u64| events::rfc3339(wall - Duration::from_millis(boot_now.saturating_sub(ms)));
        // Every managed family, also before its set first changes, and none
        // that a reload stopped managing.
        let mut active = BTreeMap::new();
        for family in Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)) {
            let set = self.active.get(&family).into_iter().flatten();
            active.insert(family.key(), self.cfg.uplink_names(set));
        }
        Status {
            version: env!("CARGO_PKG_VERSION"),
            instance: self.bus.instance().to_owned(),
            started: events::rfc3339(self.started),
            config_digest: self.cfg.digest.clone(),
            generation: status::Generations {
                desired: self.desired_generation,
                applied: self.applied_generation,
            },
            status: if self.degraded.is_empty() { "ok" } else { "degraded" },
            reasons: self.degraded.iter().copied().collect(),
            uplinks: self
                .cfg
                .uplinks
                .iter()
                .map(|u| status::UplinkStatus {
                    name: u.name.clone(),
                    id: u.id.get(),
                    interface: u.interface.clone(),
                    drained: self.drained.contains(&u.id),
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
                        state: state_name(p.machine.state()),
                        ready: p.machine.is_ready(),
                        reason: p.machine.reason().as_str(),
                        since: since(p.since_ms),
                        source: ready.map(|r| r.source),
                        gateway: ready.and_then(|r| r.gateway),
                        addresses: d
                            .map(|d| d.local_addresses.iter().copied().collect())
                            .unwrap_or_default(),
                        statistics: (&p.stats).into(),
                    })
                })
                .collect(),
            active,
            findings: self
                .config_findings
                .iter()
                .chain(&self.file_findings)
                .chain(self.nft_findings.all())
                .chain(&self.bindings.1)
                .cloned()
                .collect(),
            bindings: self.bindings.0.clone(),
            selections: self
                .cfg
                .selections
                .iter()
                .map(|s| status::SelectionStatus {
                    key: s.key.to_string(),
                    number: s.number.get(),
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

    fn set_manifest(&mut self, manifest: Manifest) {
        self.manifest = manifest;
        self.refresh_bindings();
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
        let discovered = discover::discover(&self.cfg, &self.system, self.protocol);
        let mut input = Input::default();
        for (key, raw) in discovered {
            let previous = self.paths.get(&key).and_then(|p| p.discovered.as_ref());
            let unchanged = previous == Some(&raw);
            if raw.group_only && !previous.is_some_and(|d| d.group_only) {
                self.warn_group_only(key);
            }
            if !unchanged {
                // FR-DISC-7: installation is retried at each discovery change.
                self.route_failed.remove(&key);
            }
            let mut d = raw.clone();
            if let Some(e) = self.route_failed.get(&key)
                && d.ready.is_ok()
            {
                debug!("path {key:?} not ready: route installation failed ({e})");
                d.ready = Err(Reason::RouteInstallFailed);
            }
            // The interface's settings are part of the path's installation:
            // a path is not ready until those of its family are applied, nor
            // while they fail.
            if let Some(u) = self.cfg.uplink(key.uplink)
                && self.sysctls_unapplied(&SysctlScope::Interface(u.interface.clone()), Some(key.family))
                && d.ready.is_ok()
            {
                debug!(
                    "path {key:?} not ready: sysctls of {} pending ({})",
                    u.interface,
                    self.sysctls_failed
                        .get(&u.interface)
                        .map_or("not applied yet", String::as_str)
                );
                d.ready = Err(Reason::RouteInstallFailed);
            }
            let p = self
                .paths
                .entry(key)
                .or_insert_with(|| PathRuntime::new(None, Machine::new(false, Reason::Startup, None)));
            if key.family == Family::V6 && raw.gateway_missing {
                let (since, warned) = p.gateway_wait.get_or_insert((Instant::now(), false));
                let delay = gateway_warning();
                if !*warned && since.elapsed() >= delay {
                    *warned = true;
                    let u = self.cfg.uplink(key.uplink).expect("configured");
                    let delay = if delay.subsec_millis() == 0 {
                        format!("{} s", delay.as_secs())
                    } else {
                        format!("{} ms", delay.as_millis())
                    };
                    // The causes come from the interface's settings, read
                    // outside the State task (IMPL-4).
                    let job = PersistJob::GatewayWarning {
                        uplink: u.name.clone(),
                        interface: u.interface.clone(),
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
                // FR-EV-1: address and gateway changes of an observed path.
                if let (Some(prev), Some(u)) = (p.discovered.as_ref(), self.cfg.uplink(key.uplink)) {
                    let was = prev.ready.as_ref().ok();
                    let now = raw.ready.as_ref().ok();
                    let (old, new) = (was.map(|r| r.source), now.map(|r| r.source));
                    if old != new {
                        self.pending_events
                            .push(change_event(false, &u.name, key.family, old, new));
                    }
                    let (old, new) = (was.and_then(|r| r.gateway), now.and_then(|r| r.gateway));
                    if old != new {
                        self.pending_events
                            .push(change_event(true, &u.name, key.family, old, new));
                    }
                }
            }
            let reason = d.ready.as_ref().err().copied().unwrap_or(Reason::Startup);
            let transition = p.machine.set_ready(d.ready.is_ok(), reason);
            p.discovered = Some(raw);
            input.paths.insert(
                key,
                PathInput {
                    ready: d.ready.as_ref().ok().copied(),
                    local_addresses: d.local_addresses.clone(),
                    healthy: p.machine.is_up(),
                    drained: self.drained.contains(&key.uplink),
                },
            );
            if let Some(t) = transition {
                self.transitioned(key, t);
            }
        }
        self.prune_paths(|k| input.paths.contains_key(k));
        self.manage_probers();
        for family in Family::ALL {
            if !self.cfg.manages(family) {
                continue;
            }
            let candidates = select::default_candidates(&self.cfg, &input.paths, family);
            let previous = self.active.get(&family).cloned().unwrap_or_default();
            let set = select::active_set(&candidates, self.cfg.routing.all_down_policy, &previous);
            if set != previous {
                info!(family = %family, old = ?previous, new = ?set, "active set changed");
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
        input.interfaces = Input::configured_interfaces(&self.cfg);
        input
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
        info!(selection = %key, family = %family, old = ?o.members, new = ?n.members, "selection changed");
        self.pending_events.push(
            NewEvent::new(
                EventBody::SelectionChanged {
                    old: Some(value(&o)),
                    new: Some(value(&n)),
                    reason: Some(new.reason),
                },
                message,
            )
            .object(Object::new(ObjectKind::Selection, &key))
            .family(family),
        );
    }

    /// Starts, restarts or stops probers: a prober runs while its path is
    /// ready, installation included (FR-DISC-7); any change of interface,
    /// source or settings is a new generation (FR-PROBE-1, FR-PROBE-3).
    fn manage_probers(&mut self) {
        let mask = self.cfg.routing.fwmark_mask;
        for (key, p) in self.paths.iter_mut() {
            let u = self.cfg.uplink(key.uplink).expect("configured");
            let ready = p
                .discovered
                .as_ref()
                .and_then(|d| d.ready.as_ref().ok())
                .filter(|_| p.machine.is_ready())
                .copied();
            let wanted = ready.map(|r| probe::Spec {
                path: *key,
                generation: 0,
                interface: u.interface.clone(),
                ifindex: r.ifindex,
                source: r.source,
                mark: mask.encode(FieldValue::probe(key.uplink)),
                targets: u.health.targets(key.family).to_vec(),
                interval: u.health.interval,
                timeout: u.health.timeout,
                attempts: u.health.attempts,
                required_reachable: u.health.required_reachable,
                run_to_completion: u.health.quality.enabled(),
            });
            let current = p.prober.as_ref().map(|(s, _)| probe::Spec {
                generation: 0,
                ..s.clone()
            });
            if wanted == current {
                continue;
            }
            if let Some((_, h)) = p.prober.take() {
                h.abort();
            }
            self.probe_generation += 1;
            p.generation = self.probe_generation;
            // FR-PROBE-5: a new probing generation, or a path no longer
            // ready, starts an empty window.
            p.window.clear();
            p.stats = quality::Stats::default();
            p.violating = false;
            if let Some(mut spec) = wanted {
                spec.generation = p.generation;
                let handle = probe::spawn(spec.clone(), self.probe_tx.clone());
                p.prober = Some((spec, handle));
            }
        }
    }

    /// The mark assignment of every configured path: its interface, which a
    /// reload may change while the uplink keeps its id.
    fn assignments(&self) -> BTreeSet<Assignment> {
        self.cfg
            .uplinks
            .iter()
            .flat_map(|u| {
                u.families()
                    .map(|family| (PathKey { uplink: u.id, family }, u.interface.clone()))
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
        let wanted = self.wanted_sysctls_of(scope).map(|j| j.0).unwrap_or_default();
        !wanted
            .iter()
            .filter(|s| family.is_none() || s.family.is_none() || s.family == family)
            .all(|s| applied.contains(s))
    }

    /// The wanted settings of every scope, and whether they are managed.
    fn wanted_sysctls(&self) -> BTreeMap<SysctlScope, SysctlJob> {
        let manage = self.cfg.routing.manage_sysctls;
        let mut m: BTreeMap<SysctlScope, SysctlJob> = self
            .sysctl_scopes()
            .into_iter()
            .map(|s| (s, (Vec::new(), manage)))
            .collect();
        for s in sysctl::desired(&self.cfg) {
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
        let settings: Vec<sysctl::Setting> = sysctl::desired(&self.cfg)
            .into_iter()
            .filter(|s| s.interface.as_deref() == interface)
            .collect();
        (*scope == SysctlScope::Global || !settings.is_empty()).then_some((settings, self.cfg.routing.manage_sysctls))
    }

    /// Every scope of the desired settings: the global ones, then each
    /// interface's.
    fn sysctl_scopes(&self) -> Vec<SysctlScope> {
        let interfaces: BTreeSet<String> = sysctl::desired(&self.cfg)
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
                SysctlScope::Global if !global => continue,
                _ => {}
            }
            let wanted = self.wanted_sysctls_of(&scope).unwrap_or_default();
            let seq = self.next_seq();
            let job = PersistJob::Sysctls {
                seq,
                scope: scope.clone(),
                settings: wanted.0.clone(),
                manage: wanted.1,
            };
            match self.lanes.persist(job) {
                Ok(()) => {
                    self.sysctls_flight.insert(scope, (seq, wanted));
                }
                // Retried by the next pass.
                Err(Lost::Full) => self.dirty = true,
                Err(Lost::Closed) => self.lost(),
            }
        }
    }

    /// A completed sysctl application (FR-REC-5, FR-DISC-7).
    fn sysctls_done(&mut self, seq: u64, scope: SysctlScope, result: std::result::Result<(), String>) {
        if !matches!(self.sysctls_flight.get(&scope), Some((s, _)) if *s == seq) {
            // Superseded by a reload: applied again if still wanted.
            return;
        }
        let Some((_, job)) = self.sysctls_flight.remove(&scope) else {
            return;
        };
        self.dirty = true;
        match (result, &scope) {
            (Ok(()), _) => {
                self.sysctls_pending.remove(&scope);
                self.sysctls_applied.insert(scope.clone(), job);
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
                self.sysctls_failed.insert(i.clone(), e);
                self.degrade("apply_failed");
                let backoff = self
                    .sysctl_retries
                    .get(&i)
                    .map_or(Duration::from_secs(1), |r| (r.backoff * 2).min(Duration::from_secs(60)));
                self.sysctl_retries.insert(
                    i,
                    Retry {
                        at: Instant::now() + backoff,
                        backoff,
                        attempt: SYSCTL_ATTEMPT.to_owned(),
                    },
                );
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

    /// One reconciliation pass.
    async fn step(&mut self) {
        self.planned = false;
        // A failed attempt waits for its backoff; evaluation does not.
        let waiting = self
            .retry
            .as_ref()
            .filter(|r| Instant::now() < r.at)
            .map(|r| r.attempt.clone());
        // FR-REC-3: sysctls before the routes and rules that rely on them.
        if !self.sysctls_pending.is_empty() {
            let global = waiting.as_deref() != Some(SYSCTL_ATTEMPT);
            self.dispatch_sysctls(global);
        }
        if self.installing {
            if !self.sysctls_flight.is_empty() {
                return;
            }
            self.installing = false;
        }
        if !self.sysctls_pending.is_empty() {
            // Everything depends on the global settings.
            if self.sysctls_unapplied(&SysctlScope::Global, None) {
                self.evaluate();
                return;
            }
        }
        self.reread_expired();
        if !self.reread.is_empty() {
            let tables: Vec<_> = std::mem::take(&mut self.reread).into_iter().collect();
            debug!(?tables, "re-reading tables");
            if let Err(e) = observer::reread(&self.dumper, &self.scope, &mut self.system, &tables).await {
                warn!("re-reading tables: {e}");
            }
        }
        let input = self.evaluate();
        let managed = self.cfg.firewall.mode == FirewallMode::Managed;
        let table = Arc::clone(&self.nft_table);
        let configured = self.assignments();
        // A transaction in flight keeps the nftables step as the barrier
        // until its outcome is known, also when the configuration went back
        // to the applied one meanwhile (FR-REC-3, FR-REC-9).
        let nft_pending = managed
            && (self.nft_missing
                || self.nft_flight.is_some()
                || self.nft_applied.as_ref().map(|(t, _)| t) != Some(&table));
        let new_paths = if managed {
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
        let desired = plan::plan(&self.cfg, &input);
        if self
            .last_desired
            .as_ref()
            .is_none_or(|(d, t, digest)| *d != desired || *t != table || *digest != self.cfg.digest)
        {
            self.desired_generation += 1;
            self.last_desired = Some((desired.clone(), Arc::clone(&table), self.cfg.digest.clone()));
        }
        self.planned = true;
        let before = (!new_paths.is_empty()).then(|| plan::plan(&self.cfg, &plan::without(&input, &new_paths)));
        let families: Vec<Family> = Family::ALL.into_iter().filter(|f| self.cfg.manages(*f)).collect();
        let ops = reconcile::diff(
            &self.system,
            &DiffInput {
                layout: self.layout,
                protocol: self.protocol,
                families: &families,
                before_nft: before.as_ref().unwrap_or(&desired),
                desired: &desired,
                nft_pending,
            },
        );
        // FR-COEX-4: while repairs of a kind are suspended, artifacts that a
        // third party removed come back only with a full reconciliation.
        let full = std::mem::take(&mut self.full_pass);
        if full {
            self.held_rules.clear();
            self.held_routes.clear();
        }
        let before = ops.len();
        let ops: Vec<Op> = ops
            .into_iter()
            .filter(|op| match op {
                Op::AddRule(r) => !self.held_rules.iter().any(|h| h.is(r, self.protocol)),
                Op::ReplaceRoute(r) => !self.held_routes.contains(&(r.family, r.table)),
                _ => true,
            })
            .collect();
        if ops.len() != before {
            debug!(
                held = before - ops.len(),
                "repairs held until the next full reconciliation (FR-COEX-4)"
            );
        }
        let attempt = format!("{ops:?}");
        if waiting.as_ref() == Some(&attempt) {
            self.full_pass |= full;
            return;
        }
        // IMPL-4: while the nftables lane applies a transaction, the
        // operations before the nftables step still run (withdrawals among
        // them); those after it wait for the application's completion.
        let ops: Vec<Op> = if self.nft_flight.is_some() {
            ops.into_iter().take_while(|o| !matches!(o, Op::ApplyNft)).collect()
        } else {
            ops
        };
        if ops.is_empty() {
            if self.nft_flight.is_some() || self.hand_back.is_some() {
                return;
            }
            // Routing and nftables no longer hold a departed family's
            // artifacts: its settings go back last (FR-REC-9 step 4).
            let departed = sysctl::departed(&self.manifest, &self.cfg);
            if !departed.is_empty() && self.cfg.routing.manage_sysctls {
                let seq = self.next_seq();
                match self.lanes.persist(PersistJob::HandBack {
                    seq,
                    families: departed,
                }) {
                    Ok(()) => self.hand_back = Some((seq, attempt)),
                    Err(Lost::Full) => self.dirty = true,
                    Err(Lost::Closed) => self.lost(),
                }
                return;
            }
            if self.sysctls_pending.is_empty() {
                self.applied_generation = self.desired_generation;
            }
            for kind in std::mem::take(&mut self.repairs) {
                crate::metrics::Totals::count(&mut self.totals().repairs, kind);
                self.pending_events.push(
                    NewEvent::new(
                        EventBody::ArtifactRepaired { kind, artifact: None },
                        format!("PolyWAN's {} removed by a third party restored", kind.as_str()),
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
            return;
        }
        for op in &ops {
            debug!("{op}");
        }
        let count = ops.len();
        let result = reconcile::execute(&self.client, &mut self.system, &self.scope, self.protocol, ops).await;
        match result {
            Ok(nft_due) => {
                if nft_due {
                    // The operations before it are applied: the table goes
                    // to the nftables lane, the rest waits for it.
                    self.applied_ops += count - 1;
                    let seq = self.next_seq();
                    let job = NftJob::Apply {
                        seq,
                        nft: self.cfg.firewall.nft_path.clone(),
                        change: nft::Change::Replace(Arc::clone(&table)),
                    };
                    match self.lanes.nft(job) {
                        Ok(()) => {
                            self.nft_flight = Some(NftFlight {
                                seq,
                                table,
                                configured,
                                attempt,
                                replace: true,
                            })
                        }
                        Err(Lost::Full) => self.dirty = true,
                        Err(Lost::Closed) => self.lost(),
                    }
                    return;
                }
                self.applied_ops += count;
                // Routes of uplinks whose assignments were just installed
                // and paths whose routes failed are reconsidered; the pass
                // that finds nothing to do reports the application.
                self.dirty = true;
            }
            Err(f) => self.failed(f, attempt),
        }
    }

    /// The nftables lane applied a transaction, or failed to (FR-REC-5).
    fn nft_applied(&mut self, seq: u64, result: std::result::Result<Option<nftctl::Listing>, String>) {
        let Some(flight) = self.nft_flight.take_if(|f| f.seq == seq) else {
            return;
        };
        self.dirty = true;
        match result {
            Ok(listing) => {
                // The kernel holds this table, whatever the configuration
                // became meanwhile: the next pass compares against it.
                if flight.replace {
                    // A replacement resets the counters (FR-FW-7, FR-KS-6).
                    self.forward_watch.restart();
                    self.rejections
                        .restart(flight.table.counters.iter().map(|c| c.name.clone()));
                    self.nft_listing = listing;
                }
                self.nft_applied = Some((flight.table, flight.configured));
                self.nft_missing = false;
                self.applied_ops += 1;
            }
            Err(error) => self.failed(
                Failure::new(Op::ApplyNft.to_string(), FailureKind::Nftables, error),
                flight.attempt,
            ),
        }
    }

    /// The persistence lane handed families back (FR-REC-9 step 4).
    fn handed_back(&mut self, seq: u64, result: std::result::Result<(), String>) {
        let Some((_, attempt)) = self.hand_back.take_if(|(s, _)| *s == seq) else {
            return;
        };
        self.dirty = true;
        if let Err(error) = result {
            self.failed(
                Failure::new("restore sysctls of a handed-back family", FailureKind::Sysctl, error),
                attempt,
            );
        }
    }

    fn applied(&mut self) {
        let retried = self.retry.take().is_some();
        if self.sysctls_failed.is_empty() && (retried || self.degraded.contains("apply_failed")) {
            info!("desired state fully applied");
            self.recover("apply_failed");
        }
    }

    /// FR-REC-5: report, count, retry with exponential backoff (1 s to 60 s).
    fn failed(&mut self, f: Failure, attempt: String) {
        self.attempted = true;
        let count = crate::metrics::Totals::count(&mut self.totals().apply_failures, f.kind);
        error!(operation = %f.op, kind = f.kind.as_str(), errno = ?f.errno, extack = ?f.extack, failures = count, "apply_failed: {}", f.error);
        self.pending_events
            .push(failure_event(&f.op, f.kind, f.errno, f.extack.as_deref()));
        self.degrade("apply_failed");
        // FR-REC-5: a command not yet applied reports the failed step.
        if let Some(Active::Applying { answer, reply, .. }) =
            self.command.take_if(|c| matches!(c, Active::Applying { .. }))
        {
            let step = FailedStep {
                kind: step_kind(f.kind),
                operation: f.op.clone(),
                errno: f.errno,
            };
            let _ = reply.send(answer.answer(None, vec![step]));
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
                self.route_failed.insert(*key, f.error.clone());
            }
        }
        // The backoff grows while the same attempt keeps failing.
        let backoff = match &self.retry {
            Some(r) if r.attempt == attempt => (r.backoff * 2).min(Duration::from_secs(60)),
            _ => Duration::from_secs(1),
        };
        self.retry = Some(Retry {
            at: Instant::now() + backoff,
            backoff,
            attempt,
        });
        self.dirty = true;
    }

    /// FR-CFG-18 and FR-CFG-7: the configuration file as it is on disk,
    /// against the running configuration.
    fn config_file_checked(&mut self, c: worker::ConfigFile) {
        self.file_check = false;
        if self.reload.is_some() {
            return;
        }
        let since = events::rfc3339(std::time::SystemTime::now());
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
        findings.extend(unmanaged.items.iter().filter_map(|d| d.status_finding(&since)));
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

    /// The table, the flowtables and the ruleset are listed by the nftables
    /// lane, after any application already queued there (IMPL-4).
    fn inspect_nft(&mut self) {
        if self.inspection.is_none() {
            let seq = self.next_seq();
            let job = NftJob::Inspect {
                seq,
                nft: self.cfg.firewall.nft_path.clone(),
            };
            match self.lanes.nft(job) {
                Ok(()) => self.inspection = Some(seq),
                Err(Lost::Full) => {}
                Err(Lost::Closed) => self.lost(),
            }
        }
    }

    async fn full_reconciliation(&mut self) {
        if self.reload.is_none() && !std::mem::replace(&mut self.file_check, true) {
            let default = PathBuf::from(config::DEFAULT_PATH);
            self.lanes.check_config_file(
                self.config_path.clone(),
                self.cfg.digest.clone(),
                (self.config_path != default).then_some(default),
            );
        }
        match observer::resync(&self.dumper, &self.scope, &self.system).await {
            Ok(v) => {
                self.system = v.system;
                self.resync_due |= v.interrupted;
            }
            Err(e) => warn!("full reconciliation dump failed: {e}"),
        }
        self.inspect_nft();
        for o in self.ownership.values_mut() {
            if o.conflict {
                o.clean_reconciliations += 1;
                if o.clean_reconciliations >= 2 {
                    o.conflict = false;
                    info!("ownership conflict cleared");
                }
            }
        }
        if self.ownership.values().all(|o| !o.conflict) {
            self.recover("ownership_conflict");
        }
        self.route_failed.clear();
        self.full_pass = true;
        self.dirty = true;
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
        };
        self.lanes.validate_reload(seq, self.config_path.clone(), context);
        self.reload = Some(ReloadPhase::Validating(seq));
    }

    fn reload_failed(&mut self, digest: Option<String>, errors: Vec<Diagnostic>) {
        for e in &errors {
            error!("reload_failed: {} {e}", e.code.as_str());
        }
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
                digest,
                findings,
                generation: None,
            };
            let _ = reply.send(Answer::json(StatusCode::CONFLICT, &answer));
        }
        // Diagnostics stay in the log (FR-API-2, IMPL-11).
        self.pending_events.push(NewEvent::new(
            EventBody::reload_failed(),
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
            self.record_flowtables(listing);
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
        for w in &v.warnings {
            warn!("{} {w}", w.code.as_str());
        }
        let checked = ReloadMeta {
            digest,
            warnings: v.warnings,
        };
        // FR-API-1, FR-MET-1: the listeners are prepared before the commit.
        let Some(api) = self.api.clone() else {
            let e = Diagnostic::invalid(None, "", "the API is not running");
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
                    config: new,
                    drained,
                    checked,
                })
            }
            Err(Lost::Full) => {
                self.api_command(crate::api::Command::Rollback);
                {
                    let e = Diagnostic::invalid(None, "", "the persistence queue is full");
                    self.reload_failed(checked.digest, vec![e])
                }
            }
            Err(Lost::Closed) => self.lost(),
        }
    }

    fn api_command(&mut self, c: crate::api::Command) {
        if let Some(api) = &self.api
            && !api.send(c)
        {
            warn!("the API manager did not take a command");
        }
    }

    /// The manifest and the drain intent are written: the reload commits.
    fn reload_bound(&mut self, seq: u64, result: std::result::Result<(), Vec<String>>) {
        let Some(ReloadPhase::Binding {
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
            self.api_command(crate::api::Command::Rollback);
            let errors = errors.into_iter().map(|e| Diagnostic::invalid(None, "", e)).collect();
            return self.reload_failed(checked.digest, errors);
        }
        self.api_command(crate::api::Command::Commit);
        self.config_findings = status_findings(&checked.warnings);
        self.file_differs_since = None;
        self.file_findings.clear();
        let new = Arc::unwrap_or_clone(config);
        self.drained = drained;
        // FR-FW-7 counts by a downlink's index in the configuration.
        if new.downlinks != self.cfg.downlinks {
            self.forward_watch = forwarding::Watch::default();
        }
        self.cfg = new;
        self.refresh_bindings();
        self.refresh_forwarding();
        self.refresh_kill_switch();
        self.nft_table = nft_table(&self.cfg);
        // FR-FW-2: the loaded table against the new derivation at once.
        if self.cfg.firewall.mode == FirewallMode::External {
            self.inspect_nft();
        }
        // Paths exist only for configured uplinks: those of removed uplinks
        // go at once, with their probers, and so do their metrics' totals
        // (an id names one uplink until it is forgotten, FR-MARK-4).
        let configured: BTreeSet<UplinkId> = self.cfg.uplinks.iter().map(|u| u.id).collect();
        self.totals().retain_uplinks(|id| configured.contains(&id));
        self.prune_paths(|k| configured.contains(&k.uplink));
        self.scope.discovery_tables = self.cfg.routing.discovery_tables.clone();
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
            if self.retry.as_ref().is_some_and(|r| r.attempt == SYSCTL_ATTEMPT) {
                self.retry = None;
            }
        }
        // Settings of the previous configuration still being applied are
        // forgotten: their completions only update the manifest.
        self.sysctls_flight.clear();
        self.bus.select("email", Some(email_selection(&self.cfg)));
        self.notify_config.send_replace(Arc::new(self.cfg.notify.clone()));
        info!("config_reloaded");
        self.pending_events.push(NewEvent::new(
            EventBody::config_reloaded(),
            "the configuration was reloaded",
        ));
        // Committed: the API's reload completes when applied.
        if !self.reload_again
            && let Some(Active::Reloading { reply, .. }) =
                self.command.take_if(|c| matches!(c, Active::Reloading { .. }))
        {
            let findings = checked
                .warnings
                .iter()
                .filter_map(|w| w.finding(Channel::Reload, &self.config_path))
                .collect();
            self.command = Some(Active::Applying {
                target: None,
                since: Instant::now(),
                step: "respond reload",
                answer: Pending::Reload {
                    digest: checked.digest,
                    findings,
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
            Done::NftApplied { seq, result } => self.nft_applied(seq, result),
            Done::NftInspected {
                seq,
                table,
                flowtables,
                ruleset,
            } => {
                if self.inspection.take_if(|s| *s == seq).is_some() {
                    // The lane runs its jobs in order: a listing that arrives
                    // while a transaction is in flight was taken before it,
                    // and is discarded (design D10).
                    if self.nft_flight.is_none() {
                        self.check_nft(table);
                    }
                    self.record_flowtables(&flowtables);
                    self.record_writers(&ruleset);
                    self.dirty = true;
                }
            }
            Done::NftCounters { seq, counters, chains } => self.counters_read(seq, counters, chains),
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
            Done::HandedBack { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.handed_back(seq, result);
            }
            Done::Reload(outcome) => self.reload_validated(outcome),
            Done::ConfigFile(c) => self.config_file_checked(c),
            Done::ApiPrepared { seq, result } => self.api_prepared(seq, result),
            Done::Drained { seq, result } => self.drained(seq, result),
            Done::Forgotten { seq, result, manifest } => {
                self.set_manifest(manifest);
                self.forgotten(seq, result);
            }
        }
    }

    async fn event_loop(
        &mut self,
        mut subscription: Subscription,
        mut probe_rx: mpsc::Receiver<probe::Report>,
        mut done_rx: mpsc::Receiver<Done>,
        mut orders_rx: mpsc::Receiver<Order>,
    ) -> Result<()> {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        let mut hup = signal(SignalKind::hangup())?;
        let mut next_full = Instant::now() + self.cfg.routing.reconcile_interval;
        let (ra_tx, mut ra_rx) = mpsc::unbounded_channel();
        // A raw socket, as the ICMP probes need anyway.
        let listener = crate::ra::spawn(ra_tx).context("listening to Router Advertisements")?;
        loop {
            if self.dirty {
                self.dirty = false;
                self.step().await;
                self.status_dirty = true;
                // The generation that includes the command's change (FR-API-3).
                if self.planned
                    && let Some(Active::Applying {
                        target: target @ None, ..
                    }) = &mut self.command
                {
                    *target = Some(self.desired_generation);
                }
            }
            self.check_command();
            if let Some(e) = self.fatal.take() {
                bail!("{e}");
            }
            self.flush_events();
            self.notify_systemd();
            if std::mem::take(&mut self.resync_due) {
                info!("a netlink dump was still interrupted after its retries: full resynchronisation");
                next_full = next_full.min(Instant::now() + RESYNC_AFTER_INTERRUPTED);
            }
            let wake = self
                .retry
                .iter()
                .chain(self.sysctl_retries.values())
                .map(|r| r.at)
                .chain(self.notify_retry)
                .chain(self.next_expiry())
                .chain(self.paths.values().filter_map(|p| match p.gateway_wait {
                    Some((since, false)) => Some(since + gateway_warning()),
                    _ => None,
                }))
                .chain(match &self.command {
                    Some(Active::Applying { since, .. }) => Some(*since + COMMAND_WAIT),
                    _ => None,
                })
                .fold(next_full, Instant::min);
            // FR-FW-7, FR-KS-6: the counters, every 10 s.
            let counters = self.counters_wanted().then_some(self.next_counters);
            let wake_any = counters.map_or(wake, |c| c.min(wake));
            let checkpoint_due = self.last_checkpoint + Duration::from_secs(30);
            tokio::select! {
                n = subscription.next() => {
                    let Some(first) = n else {
                        bail!("the netlink subscription closed");
                    };
                    // A burst is handled in one pass: the notifications
                    // already queued first.
                    let queued = batch(first, || subscription.queued(), NOTIFICATION_BATCH, |n| {
                        matches!(n, Notification::Overrun)
                    });
                    for n in queued {
                        match n {
                            Notification::Message { message, port, flags } => self.notification(message, port, flags),
                            Notification::Overrun => {
                                warn!("netlink notifications were lost (ENOBUFS): full resynchronisation");
                                self.full_reconciliation().await;
                            }
                        }
                    }
                }
                r = probe_rx.recv() => if let Some(r) = r { self.probe_report(r) },
                Some(o) = orders_rx.recv(), if self.command.is_none() && self.reload.is_none() => self.start_order(o),
                d = done_rx.recv() => match d {
                    Some(d) => self.completion(d),
                    None => bail!("the I/O lanes stopped"),
                },
                Some(i) = ra_rx.recv() => self.router_advertisement(i),
                _ = sleep_until(wake_any) => {
                    if counters.is_some_and(|c| Instant::now() >= c) {
                        self.read_counters();
                    }
                    if Instant::now() < wake {
                        // Only the counters were due.
                    } else if Instant::now() >= next_full {
                        next_full = Instant::now() + self.cfg.routing.reconcile_interval;
                        self.full_reconciliation().await;
                    } else {
                        // An expiry, a retry or a warning: the pass handles
                        // each (an expiry by reread_expired).
                        self.dirty = true;
                    }
                }
                _ = sleep_until(checkpoint_due) => self.write_checkpoint(),
                _ = hup.recv() => self.start_reload(),
                _ = term.recv() => break,
                _ = int.recv() => break,
            }
        }
        info!("daemon_stopping");
        self.pending_events
            .push(NewEvent::new(EventBody::daemon_stopping(), "polywan is stopping"));
        if let Some(n) = self.notifier.as_mut() {
            n.stopping();
        }
        self.flush_events();
        // The batch holding `daemon_stopping` and the email still waiting
        // get their last attempt (bounded by mail::SHUTDOWN).
        if let Some(mail) = self.mail.take() {
            let (done, wait) = tokio::sync::oneshot::channel();
            if mail.send(done).is_ok() {
                let _ = tokio::time::timeout(crate::mail::SHUTDOWN + Duration::from_secs(1), wait).await;
            }
        }
        listener.abort();
        for p in self.paths.values_mut() {
            if let Some((_, h)) = p.prober.take() {
                h.abort();
            }
        }
        // The API sockets go first, then the lanes (a running write
        // completes), so that the last checkpoint is not overwritten by an
        // older one.
        if let Some(api) = self.api.take() {
            api.shutdown().await;
        }
        drop(self.io.take());
        self.write_checkpoint_now();
        if self.cfg.routing.on_shutdown == OnShutdown::Cleanup {
            crate::cleanup::run(&self.cfg.config, &self.state_dir).await?;
        }
        Ok(())
    }

    fn dry_run(&mut self) -> Result<()> {
        // Cold-start view: every ready path is up (FR-HEALTH-1).
        let discovered = discover::discover(&self.cfg, &self.system, self.protocol);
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
        input.interfaces = Input::configured_interfaces(&self.cfg);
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
            },
        );
        for op in &ops {
            info!("dry run: would {op}");
        }
        for d in sysctl::differences(&sysctl::desired(&self.cfg), sysctl::read)? {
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

    #[test]
    fn a_batch_takes_nothing_beyond_its_bound_or_its_end() {
        let mut source = 2..=1001;
        let items = batch(1, || source.next(), 1000, |_| false);
        assert_eq!(items, (1..=1000).collect::<Vec<_>>());
        assert_eq!(source.next(), Some(1001), "left for the next batch");
        // An overrun ends its batch; what follows waits.
        let mut source = 2..=10;
        assert_eq!(batch(1, || source.next(), 1000, |n| *n == 5), [1, 2, 3, 4, 5]);
        assert_eq!(source.next(), Some(6));
        let mut empty = std::iter::empty::<u32>();
        assert_eq!(batch(7, || empty.next(), 1000, |_| false), [7]);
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
}
