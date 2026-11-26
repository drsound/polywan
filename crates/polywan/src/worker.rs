//! Work outside the routing executor (SPEC.md IMPL-4): a second runtime on
//! its own thread runs the `nft` subprocesses, the state-directory writes,
//! sysctl access and the validation of reloads, and reports completions to
//! the State task, which keeps handling discovery, probe results and
//! routing deadlines meanwhile.
//!
//! The lanes keep their own orders: the nftables lane applies PolyWAN's
//! transactions one at a time and does nothing else, so that a retirement
//! waits at most for one application in flight (FR-OFL-5, design note 11
//! D5); the inspection lane runs the read-only work (the listings of
//! PolyWAN's table, of the ruleset and of the counters) one at a time,
//! and the State never dispatches a listing of its own table while an
//! application is in flight, and discards one that an application
//! dispatched since may have made stale (Fable PK11-F6, Codex PK11-D3);
//! the persistence lane owns the
//! manifest (every change of it is a job of the lane, so that no write can
//! overwrite a newer one) and runs its jobs one at a time, health
//! checkpoints after every administrative job and only the latest of them;
//! the WireGuard lane reads the overlays' devices through generic netlink,
//! never behind slow work of the others (design note 9 D3); the conntrack
//! lane runs the operations on conntrack entries one at a time, whose
//! dumps never wait behind `nft` or manifest writes nor delay them
//! (design note 10 D3).

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info, warn};

use crate::checks;
use crate::config::{self, BindingKind, Config, Diagnostic, Resolved, Structural};
use crate::doc::answer::ForgetAnswer;
use crate::doc::{Code, ErrorCode, ForgetResult, Object};
use crate::inbox::Item;
use crate::model::Family;
use crate::nftctl;
use crate::state::{self, Checkpoint, DrainState, Forgotten, Manifest, StateDir};
use crate::sysctl::{self, Setting};

/// The I/O thread and its runtime.
pub struct Io {
    handle: Handle,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Io {
    pub fn start() -> std::io::Result<Io> {
        let (handle_tx, handle_rx) = std::sync::mpsc::channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let thread = std::thread::Builder::new().name("polywan-io".into()).spawn(move || {
            // The blocking pool's threads outlive the 30 s between health
            // checkpoints instead of being started for each one.
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .thread_keep_alive(std::time::Duration::from_secs(60))
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = handle_tx.send(Err(e));
                    return;
                }
            };
            let _ = handle_tx.send(Ok(rt.handle().clone()));
            rt.block_on(async {
                let _ = stopped.await;
            });
        })?;
        let handle = handle_rx
            .recv()
            .map_err(|_| std::io::Error::other("the I/O thread did not start"))??;
        Ok(Io {
            handle,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}

impl Drop for Io {
    /// Stops the runtime, which cancels its tasks (an `nft` child is
    /// killed with its task), and waits for the thread.
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A set of sysctls applied together.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SysctlScope {
    Global,
    Interface(String),
}

impl std::fmt::Display for SysctlScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SysctlScope::Global => f.write_str("global"),
            SysctlScope::Interface(i) => f.write_str(i),
        }
    }
}

/// Jobs of the nftables lane: mutations only.
pub enum NftJob {
    /// Applies a change, rendered right before `nft` runs (FR-KS-7), then
    /// lists the table for the comparisons of full reconciliations
    /// (FR-REC-6); a retirement keeps the table's structure, whose listing
    /// stays the one recorded (design note 11 D4): it is not listed.
    Apply {
        seq: u64,
        nft: PathBuf,
        change: crate::nft::Change,
        phases: Phases,
    },
}

/// How the nftables lane applies a change (FR-OFL-5 as amended,
/// [`crate::nft::Phase`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phases {
    /// One transaction.
    One,
    /// A change carrying the offload objects while old ones may remain:
    /// the removal, the barrier when `barrier`, then the installation, in
    /// one job, so that nothing else interleaves and the State sees one
    /// completion. Every failure is read back.
    Two { barrier: bool },
}

/// Jobs of the inspection lane: read-only (design note 11 D5).
pub enum InspectJob {
    /// Lists PolyWAN's table, the flowtables and the rules of the ruleset
    /// (FR-REC-6, FR-CT-2, FR-CT-6, FR-ROUTE-10).
    Inspect { seq: u64, nft: PathBuf },
    /// Lists PolyWAN's named counters (FR-FW-7, FR-KS-6), with `record`
    /// its whole table for the records of rejected packets (FR-KS-9), and
    /// with `chains` every chain (FR-FW-7's text).
    Counters {
        seq: u64,
        nft: PathBuf,
        chains: bool,
        record: bool,
    },
}

/// Jobs of the conntrack lane (design note 10 D3).
pub enum CtJob {
    /// Clears a forgotten uplink's label bit (FR-MARK-4).
    Clear {
        seq: u64,
        bit: u8,
        nft: PathBuf,
        cancel: crate::flows::Cancel,
    },
    /// `reset-udp-flows` (FR-UDP-6).
    Reset {
        seq: u64,
        plan: crate::flows::ResetPlan,
        cancel: crate::flows::Cancel,
    },
    /// UDP recovery's evaluation of a failed uplink (FR-UDP-3).
    Recover {
        seq: u64,
        plan: Box<crate::flows::RecoveryPlan>,
        cancel: crate::flows::Cancel,
    },
    /// The sweep of an ended portal-login window's connections (FR-KS-4).
    Sweep {
        seq: u64,
        value: u32,
        mask: u32,
        cancel: crate::flows::Cancel,
    },
    /// A not-connecting overlay's transport entries (FR-KS-13, design note
    /// 10 D13).
    Transport {
        seq: u64,
        listen_port: u16,
        endpoints: Vec<std::net::SocketAddr>,
        /// The router's addresses: the transport's sources.
        router: std::collections::BTreeSet<std::net::IpAddr>,
        cancel: crate::flows::Cancel,
    },
}

/// Jobs of the persistence lane.
pub enum PersistJob {
    /// Records the baselines write-ahead and applies the settings of a
    /// scope (FR-REC-3, FR-DISC-7); only checks them without management.
    Sysctls {
        seq: u64,
        /// For an interface's settings, the device they are for: nothing
        /// is read or written when the name is another device's (a rename
        /// meanwhile, Codex PK12A-C3).
        ifindex: Option<u32>,
        scope: SysctlScope,
        settings: Vec<Setting>,
        manage: bool,
        /// A full reconciliation's repair (FR-REC-6): forwarding is not
        /// read, and the settings found changed are reported.
        repair: bool,
    },
    /// Validates a reloaded configuration against the manifest, binds its
    /// uplinks write-ahead and prunes the drain intent (FR-SEL-3).
    Bind {
        seq: u64,
        config: Arc<Resolved>,
        drain: Option<DrainState>,
    },
    /// Restores the settings the configuration relinquished (§4.6,
    /// FR-REC-3, FR-REC-9).
    Relinquish { seq: u64, keys: Vec<String> },
    /// The drain intent, durably before it is applied (FR-SEL-3).
    Drain { seq: u64, state: DrainState },
    /// Releases an uplink's id once its label clear completed
    /// (FR-MARK-4): only the clear recorded with `number` and `since`.
    Release {
        seq: u64,
        key: String,
        number: u8,
        since: String,
    },
    /// `forget KIND NAME` against the running configuration (FR-MARK-4).
    Forget {
        seq: u64,
        kind: BindingKind,
        name: String,
        config: Arc<Config>,
    },
    /// The window record, before a bootstrap window opens (FR-KS-10).
    Window { seq: u64, record: state::WindowRecord },
    /// The overlay record, when what it remembers changes (FR-KS-12); a
    /// failure is logged, the next change writes it again.
    Overlays(state::OverlayRecord),
    /// A health checkpoint; only the latest waiting one is written.
    Checkpoint(Box<Checkpoint>),
    /// The identification's names in the manifest (FR-DISC-1, IMPL-5): the
    /// last name matched for each configured permanent address, and the
    /// recorded settings of devices renamed under the same incarnation
    /// moved from the old name to the new one (PK12-D20), queued before any
    /// setting is written under the new name; each batch is one
    /// identification change's renames, moved together.
    Names {
        seq: u64,
        last_names: BTreeMap<String, String>,
        renames: Vec<Vec<(String, String)>>,
    },
    /// The FR-SYS-3 warning about a missing IPv6 gateway: the causes read
    /// from the interface's settings.
    GatewayWarning {
        path: crate::model::PathKey,
        interface: String,
        delay: String,
    },
}

/// What a lane reports to the State task.
pub enum Done {
    /// tailscaled's local interface read (design note 9 D15).
    Tailscale {
        seq: u64,
        result: Result<crate::tailscale::State, String>,
    },
    /// The WireGuard endpoints read from the configuration files (FR-KS-9).
    Endpoints {
        seq: u64,
        read: crate::endpoints::Read,
    },
    /// FR-SYS-3: the likely causes of a missing IPv6 gateway on a path.
    GatewayMissing {
        path: crate::model::PathKey,
        interface: String,
        delay: String,
        causes: String,
    },
    /// The overlay record written, or why not (FR-KS-12).
    OverlaysWritten {
        result: Result<(), String>,
    },
    /// The window record written, or why not (FR-KS-10).
    WindowWritten {
        seq: u64,
        result: Result<(), String>,
    },
    NftApplied {
        seq: u64,
        result: Result<(), String>,
        /// The table read back after the application (`None` inside when
        /// it does not exist); `None` when it was not listed: after a
        /// retirement, which keeps the structure listed, and after a
        /// failure, except for a removal and a change applied in two
        /// phases (design note 11 D9, Codex PK11B-T5).
        listing: Option<Result<Option<nftctl::Listing>, String>>,
        /// A change applied in two phases failed after its removal
        /// committed: the old objects were removed.
        removed: bool,
        /// A change applied in two phases got past its removal and barrier:
        /// the old flowtable's destruction is complete.
        fenced: bool,
    },
    NftInspected {
        seq: u64,
        table: Result<Option<nftctl::Listing>, String>,
        /// The terse ruleset: the flowtables (FR-CT-2) and the writers of
        /// other tables (§7.4).
        ruleset: Result<Value, String>,
        /// The offload scanner's other sources, with the ruleset (FR-OFL-8).
        scan: Option<nftctl::ScanSources>,
        /// The kernel's interfaces by index around the table's listing,
        /// when two reads agreed (`nftctl::bracketed_names`).
        names: Option<BTreeMap<u32, String>>,
    },
    NftCounters {
        seq: u64,
        counters: Result<Value, String>,
        chains: Option<Result<Value, String>>,
    },
    /// The evidence sets' occupancy and the flowtable's connections
    /// (design note 11 D12).
    OffloadSample {
        seq: u64,
        sample: crate::offload::evidence::Sample,
    },
    /// Offload's inputs read from the system (IMPL-4); `None` when the
    /// read panicked or, with `ended` false, outlived its deadline.
    OffloadRead {
        seq: u64,
        read: Option<Box<crate::offload::Read>>,
        ended: bool,
    },
    IptablesRaw {
        seq: u64,
        saved: Result<Vec<(Family, String)>, String>,
    },
    Sysctls {
        seq: u64,
        scope: SysctlScope,
        /// The settings set again, by a repair.
        result: Result<Vec<String>, String>,
        manifest: Manifest,
    },
    /// The manifest as written, or the conflicts and errors that rejected
    /// the reload; `manifest` is the lane's manifest either way.
    Bound {
        seq: u64,
        result: Result<(), Vec<String>>,
        manifest: Manifest,
    },
    Relinquished {
        seq: u64,
        result: Result<(), String>,
        manifest: Manifest,
    },
    /// The identification's names recorded ([`PersistJob::Names`]).
    Named {
        seq: u64,
        result: Result<(), String>,
        manifest: Manifest,
    },
    Drained {
        seq: u64,
        result: Result<(), String>,
    },
    /// A label clear ended (FR-MARK-4).
    Cleared {
        seq: u64,
        result: crate::flows::Cleared,
    },
    /// A reset ended (FR-UDP-6).
    Reset {
        seq: u64,
        result: crate::flows::Reset,
    },
    /// A recovery evaluation ended (FR-UDP-4).
    Recovered {
        seq: u64,
        result: crate::flows::Recovered,
    },
    /// A portal-login window's sweep ended (FR-KS-4).
    Swept {
        seq: u64,
        result: crate::flows::Swept,
    },
    /// A transport's entries: default zone and mark of each.
    Transport {
        seq: u64,
        result: Result<Vec<(bool, u32)>, String>,
    },
    /// An uplink's id released, or why not; the lane's manifest.
    Released {
        seq: u64,
        result: Result<(), String>,
        manifest: Manifest,
    },
    /// What `forget` did, or why not; the lane's manifest either way.
    Forgotten {
        seq: u64,
        result: Result<ForgetAnswer, (ErrorCode, String)>,
        manifest: Manifest,
    },
    Reload(ReloadOutcome),
    /// The configuration file as it is on disk (FR-CFG-18, FR-CFG-7).
    ConfigFile(ConfigFile),
    /// The API listeners of a reloaded configuration are bound (FR-API-1).
    ApiPrepared {
        seq: u64,
        result: Result<(), crate::api::PrepareError>,
    },
    /// The API manager serves them (A10).
    ApiCommitted {
        seq: u64,
        result: Result<(), crate::api::CommitError>,
    },
    /// A WireGuard device read (design note 9 D3).
    Wireguard {
        job: crate::overlay::track::Job,
        result: Result<crate::netlink::wireguard::Device, crate::netlink::wireguard::ReadError>,
    },
    /// The sockets carrying mark bits outside the field, with their owners
    /// (design note 9 D9).
    Sockets {
        seq: u64,
        result: Result<crate::sockets::SocketsRead, String>,
    },
    /// The cached IPv6 exceptions deleted (FR-KS-6).
    Exceptions {
        seq: u64,
        result: Result<crate::exceptions::Swept, String>,
    },
}

/// A validated reload, or the findings that rejected it; the digest of the
/// bytes captured, if any (FR-CFG-7, FR-CFG-8), and the flowtable
/// inspection of the running configuration either way (FR-CT-2).
pub struct ReloadOutcome {
    pub seq: u64,
    pub digest: Option<String>,
    pub result: Result<Validated, Vec<Diagnostic>>,
    pub running_flowtables: Option<Result<Value, String>>,
}

/// A reloaded configuration that passed validation.
pub struct Validated {
    pub config: Box<Resolved>,
    pub endpoints: Vec<crate::api::Endpoint>,
    /// The warnings and information that accept it (FR-CFG-8).
    pub warnings: Vec<Diagnostic>,
    /// Its WireGuard files (FR-KS-9, FR-KS-12).
    pub files: crate::endpoints::Read,
    /// Its groups' availability test (FR-GRP-1).
    pub groups: Option<crate::groups::check::Checked>,
}

/// Senders of the lanes.
#[derive(Clone)]
pub struct Lanes {
    handle: Handle,
    nft: mpsc::Sender<NftJob>,
    inspect: mpsc::Sender<InspectJob>,
    persist: mpsc::Sender<PersistJob>,
    wireguard: mpsc::Sender<crate::overlay::track::Job>,
    conntrack: mpsc::Sender<CtJob>,
    done: mpsc::Sender<Item>,
}

/// A job that could not be queued: the queue was full, or the lane is gone
/// (an internal task ended, FR-REC-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    Full,
    Closed,
}

impl<T> From<mpsc::error::TrySendError<T>> for Lost {
    fn from(e: mpsc::error::TrySendError<T>) -> Lost {
        match e {
            mpsc::error::TrySendError::Full(_) => Lost::Full,
            mpsc::error::TrySendError::Closed(_) => Lost::Closed,
        }
    }
}

/// Bound of each lane's queue: the State task keeps at most one job of a
/// kind in flight, so the queues stay short.
const LANE_QUEUE: usize = 64;

impl Lanes {
    /// Starts the lanes on the I/O runtime; completions arrive in the
    /// State's inbox `done`. The lanes' handles let the State see one end
    /// (FR-REC-7).
    pub fn start(
        io: &Io,
        state_dir: StateDir,
        manifest: Manifest,
        done: mpsc::Sender<Item>,
    ) -> (Lanes, [tokio::task::JoinHandle<()>; 5]) {
        let (nft, nft_rx) = mpsc::channel(LANE_QUEUE);
        let (inspect, inspect_rx) = mpsc::channel(LANE_QUEUE);
        let (persist, persist_rx) = mpsc::channel(LANE_QUEUE);
        let (wireguard, wireguard_rx) = mpsc::channel(LANE_QUEUE);
        let (conntrack, conntrack_rx) = mpsc::channel(LANE_QUEUE);
        let handles = [
            io.handle().spawn(nft_lane(nft_rx, done.clone())),
            io.handle().spawn(inspect_lane(inspect_rx, done.clone())),
            io.handle()
                .spawn(persist_lane(persist_rx, done.clone(), state_dir, manifest)),
            io.handle().spawn(wireguard_lane(wireguard_rx, done.clone())),
            io.handle().spawn(conntrack_lane(conntrack_rx, done.clone())),
        ];
        (
            Lanes {
                handle: io.handle().clone(),
                nft,
                inspect,
                persist,
                wireguard,
                conntrack,
                done,
            },
            handles,
        )
    }

    /// Queues a job of the nftables lane.
    pub fn nft(&self, job: NftJob) -> Result<(), Lost> {
        self.nft.try_send(job).map_err(Lost::from)
    }

    /// Queues a job of the inspection lane.
    pub fn inspect(&self, job: InspectJob) -> Result<(), Lost> {
        self.inspect.try_send(job).map_err(Lost::from)
    }

    /// Queues a job of the persistence lane.
    pub fn persist(&self, job: PersistJob) -> Result<(), Lost> {
        self.persist.try_send(job).map_err(Lost::from)
    }

    /// Queues a read of the WireGuard lane.
    pub fn wireguard(&self, job: crate::overlay::track::Job) -> Result<(), Lost> {
        self.wireguard.try_send(job).map_err(Lost::from)
    }

    /// Queues a job of the conntrack lane.
    pub fn conntrack(&self, job: CtJob) -> Result<(), Lost> {
        self.conntrack.try_send(job).map_err(Lost::from)
    }

    /// Asks tailscaled for its state (design note 9 D15).
    pub fn tailscale(&self, seq: u64) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let result = crate::tailscale::read(&crate::test_hooks::tailscale_socket(crate::tailscale::SOCKET)).await;
            let _ = done.send(Done::Tailscale { seq, result }.into()).await;
        });
    }

    /// Lists the raw tables of iptables-nft in `families`, for its SIP
    /// helper assignments (FR-UDP-5): off the nftables lane, which it
    /// never holds up (PK10-F4).
    pub fn iptables_raw(&self, seq: u64, families: std::collections::BTreeSet<Family>) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let saved = nftctl::iptables_raw(&families).await;
            let _ = done.send(Done::IptablesRaw { seq, saved }.into()).await;
        });
    }

    /// Reads the WireGuard endpoints of `interfaces` from the
    /// configuration files (FR-KS-9), off the State's thread.
    pub fn endpoints(&self, seq: u64, interfaces: Vec<String>) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let read = tokio::task::spawn_blocking(move || {
                crate::endpoints::read(
                    &interfaces,
                    std::path::Path::new(crate::endpoints::WG_QUICK_DIR),
                    std::path::Path::new(crate::endpoints::NM_PROFILES_DIR),
                )
            })
            .await
            .unwrap_or_default();
            let _ = done.send(Done::Endpoints { seq, read }.into()).await;
        });
    }

    /// Samples the evidence sets `sets` and the flowtable's connections
    /// (design note 11 D12), in a task of its own: never behind a lane's
    /// jobs, nor holding one up for the dumps' seconds.
    pub fn offload_sample(&self, seq: u64, sets: Vec<String>) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let sample = crate::offload::evidence::sample(sets).await;
            let _ = done.send(Done::OffloadSample { seq, sample }.into()).await;
        });
    }

    /// Reads offload's inputs (`offload::read`), off the State's thread.
    /// A read that outlives `offload::READ_DEADLINE` is answered with
    /// nothing (`ended` false), then again when it ends.
    pub fn offload_read(
        &self,
        seq: u64,
        configured: std::collections::BTreeSet<crate::offload::PppDevice>,
        ether: std::collections::BTreeSet<String>,
        clock: crate::offload::pppd::Clock,
        kernel: Option<crate::offload::kernel::Release>,
    ) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let mut job = tokio::task::spawn_blocking(move || crate::offload::read(configured, ether, clock, kernel));
            let read = match tokio::time::timeout(crate::offload::READ_DEADLINE, &mut job).await {
                Ok(read) => read,
                Err(_) => {
                    let late = Done::OffloadRead {
                        seq,
                        read: None,
                        ended: false,
                    };
                    let _ = done.send(late.into()).await;
                    job.await
                }
            };
            let read = read.ok().map(Box::new);
            let _ = done.send(Done::OffloadRead { seq, read, ended: true }.into()).await;
        });
    }

    /// Reads the sockets whose mark has bits outside `field` and their
    /// owners, in a task of its own: never behind a lane's jobs (design note
    /// 9, round 1).
    pub fn sockets(&self, seq: u64, field: u32, transports: std::collections::BTreeSet<(u32, u32)>) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let result = crate::sockets::read(field, transports).await;
            let _ = done.send(Done::Sockets { seq, result }.into()).await;
        });
    }

    /// Deletes the cached IPv6 exceptions of `scope` (FR-KS-6), in a task
    /// of its own.
    pub fn exceptions(&self, seq: u64, scope: crate::exceptions::Scope) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let result = tokio::time::timeout(crate::exceptions::DEADLINE, crate::exceptions::sweep(scope))
                .await
                .unwrap_or_else(|_| Err("the deletion of cached IPv6 routes did not finish in time".into()));
            let _ = done.send(Done::Exceptions { seq, result }.into()).await;
        });
    }

    /// Runs `task` on the I/O runtime, outside the State (INV-8).
    pub fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        self.handle.spawn(task);
    }

    /// Prepares the API and metrics listeners of a reloaded configuration.
    pub fn prepare_api(&self, seq: u64, api: crate::api::Api, endpoints: Vec<crate::api::Endpoint>) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let result = api.prepare(seq, endpoints).await;
            let _ = done.send(Done::ApiPrepared { seq, result }.into()).await;
        });
    }

    /// Has the API manager serve preparation `id` (A10).
    pub fn commit_api(&self, seq: u64, api: crate::api::Api, id: u64) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let result = api.commit(id).await;
            let _ = done.send(Done::ApiCommitted { seq, result }.into()).await;
        });
    }

    /// Reads the configuration file as it is on disk (FR-CFG-18); its
    /// offline validation only when its digest differs from `running`.
    pub fn check_config_file(&self, path: PathBuf, running: String, default: Option<PathBuf>) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let checked = tokio::task::spawn_blocking(move || config_file(&path, &running, default.as_deref())).await;
            if let Ok(c) = checked {
                let _ = done.send(Done::ConfigFile(c).into()).await;
            }
        });
    }

    /// Validates a reload on the I/O runtime: reading and checking the file,
    /// the trust of the binaries and the accounts, the inspection of the
    /// flowtables against the running and the proposed configuration.
    pub fn validate_reload(&self, seq: u64, path: PathBuf, running: ReloadContext) {
        let done = self.done.clone();
        self.handle.spawn(async move {
            let outcome = validate(seq, &path, running).await;
            let _ = done.send(Done::Reload(outcome).into()).await;
        });
    }
}

/// The configuration file on disk, compared with the running one at a full
/// reconciliation (FR-CFG-18), and the file at the default path when the
/// daemon runs another one (FR-CFG-7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigFile {
    pub state: FileState,
    /// The digest of the file at the default path; `None` when it is the
    /// running file's path or cannot be read.
    pub default_digest: Option<String>,
    /// The families whose forwarding the kernel has on (FR-CFG-13).
    pub forwarding: Vec<Family>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileState {
    /// Valid offline, with the digest of its bytes.
    Valid(String),
    /// Invalid offline: its digest and the first problem (`line 12:
    /// unknown key ...`).
    Invalid { digest: String, problem: String },
    /// Missing or unreadable: why.
    Unreadable(String),
}

impl FileState {
    pub fn digest(&self) -> Option<&str> {
        match self {
            FileState::Valid(d) | FileState::Invalid { digest: d, .. } => Some(d),
            FileState::Unreadable(_) => None,
        }
    }
}

/// Reads the configuration file and, when its digest differs from the
/// running configuration's, validates it offline (FR-CFG-18).
pub fn config_file(path: &std::path::Path, running: &str, default: Option<&std::path::Path>) -> ConfigFile {
    let state = match config::capture(path) {
        Err(e) => FileState::Unreadable(e.to_string()),
        Ok(c) if c.digest == running => FileState::Valid(c.digest),
        Ok(c) => match config::check(&c) {
            Ok(_) => FileState::Valid(c.digest),
            Err(d) => FileState::Invalid {
                digest: c.digest,
                problem: d
                    .iter()
                    .find(|d| d.is_error())
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            },
        },
    };
    let default_digest = default
        .filter(|d| *d != path)
        .and_then(|d| config::capture(d).ok())
        .map(|c| c.digest);
    ConfigFile {
        state,
        default_digest,
        forwarding: checks::forwarding(sysctl::read),
    }
}

/// What reload validation needs of the running configuration.
pub struct ReloadContext {
    pub structural: Structural,
    pub state_dir: PathBuf,
    pub nft_path: PathBuf,
    /// The router's addresses when the reload was requested (FR-PROBE-2).
    pub local_addresses: Vec<checks::LocalAddress>,
    /// The bindings recorded in the manifest (FR-MARK-4).
    pub bindings: Vec<config::Binding>,
    /// The digest the requester read; the reload is refused when the bytes
    /// captured differ (FR-CFG-9).
    pub if_digest: Option<String>,
    /// The links, the bridges' VLANs, the clock offsets the daemon saw and
    /// NetworkManager's PPP findings when the reload was requested: the
    /// flowtable check compares the devices below the proposed interfaces,
    /// its PPP devices identified for it (FR-CT-2, night decision 26).
    pub links: std::collections::BTreeMap<u32, crate::netlink::msg::ObservedLink>,
    pub bridge_vlans: std::collections::BTreeMap<u32, crate::netlink::msg::BridgeVlans>,
    pub ppp_clock: crate::offload::pppd::Clock,
    pub network_manager: Option<std::collections::BTreeMap<String, crate::offload::ppp::Finding>>,
}

/// A configuration resolved with its warnings, or the findings that refuse
/// it.
pub type Validation = Result<(Resolved, Vec<Diagnostic>), Vec<Diagnostic>>;

/// The validation steps of a reload and of online `check-config` that
/// need no observed system: the capture, the condition, the file's own
/// rules, the reload rules against the running configuration, trust and
/// accounts (and, with `inherited`, the descriptors hooks would inherit),
/// and the resolution against the bindings that `state` gives for the
/// validated configuration (FR-CFG-3 to FR-CFG-9).
pub fn validate_file(
    path: &std::path::Path,
    running: Option<&Structural>,
    running_state_dir: Option<&std::path::Path>,
    state: impl FnOnce(&config::Config) -> Result<Vec<config::Binding>, Vec<Diagnostic>>,
    if_digest: Option<&str>,
    inherited: &[i32],
) -> (Option<String>, Validation) {
    let capture = match config::capture(path) {
        Ok(c) => c,
        Err(e) => {
            return (None, Err(vec![Diagnostic::unreadable(&e)]));
        }
    };
    validate_captured(path, &capture, running, running_state_dir, state, if_digest, inherited)
}

/// [`validate_file`] of bytes already captured from `path` (the diagnostic
/// report validates the bytes it shows, FR-API-9).
pub fn validate_captured(
    path: &std::path::Path,
    capture: &config::Capture,
    running: Option<&Structural>,
    running_state_dir: Option<&std::path::Path>,
    state: impl FnOnce(&config::Config) -> Result<Vec<config::Binding>, Vec<Diagnostic>>,
    if_digest: Option<&str>,
    inherited: &[i32],
) -> (Option<String>, Validation) {
    let digest = Some(capture.digest.clone());
    // FR-CFG-9: before anything else, so that nothing of the reload happens.
    if let Some(wanted) = if_digest
        && !wanted.eq_ignore_ascii_case(&capture.digest)
    {
        let d = Diagnostic::error(
            Code::DigestMismatch,
            Object::daemon(),
            "",
            format!(
                "the configuration file changed since it was read (its digest is now {})",
                capture.digest
            ),
            "Read the file again and reload with its new digest (polywan reload --if-digest DIGEST), or reload without --if-digest to apply whatever the file now holds. Why: --if-digest asks PolyWAN to apply exactly the version that was read, and the file now holds another one, so nothing of the reload happened.",
        );
        return (digest, Err(vec![d]));
    }
    let checked = match config::check(capture) {
        Ok(c) => c,
        Err(d) => return (digest, Err(d)),
    };
    let mut refused: Vec<Diagnostic> = running
        .map(|structural| structural.changes(&checked.config.structural()))
        .unwrap_or_default()
        .into_iter()
        .map(|key| {
            Diagnostic::error(
                Code::ManifestConflict,
                Object::setting(key),
                key,
                format!("{key} cannot change on reload"),
                format!(
                    "Stop PolyWAN, run polywan cleanup, then start it with the new setting; or put back the running value to reload the rest. Why: {key} is a structural setting, by which PolyWAN's rules, tables and marks are laid out, and moving them while PolyWAN runs could leave connections without routing."
                ),
            )
        })
        .collect();
    // The state directory holds the bindings and the sysctl baselines.
    if let Some(running) = running_state_dir
        && checked.config.state_dir != running
    {
        refused.push(Diagnostic::error(
            Code::ConfigInvalid,
            Object::daemon(),
            "state_dir",
            format!("state_dir cannot change while PolyWAN runs (it uses {})", running.display()),
            format!(
                "Put back state_dir = \"{}\" to reload the rest; to move the state directory, stop PolyWAN, move the directory, then start PolyWAN. Why: the running PolyWAN keeps its bindings and the sysctls' earlier values there.",
                running.display()
            ),
        ));
    }
    if !refused.is_empty() {
        return (digest, Err(refused));
    }
    // FR-CFG-5: nothing configured runs before its ownership is verified.
    let runnable = checks::runnable(path, &checked.config, inherited);
    let mut errors = runnable.refused.items;
    errors.extend(runnable.failed.into_iter().map(Diagnostic::not_checked));
    if errors.iter().any(Diagnostic::is_error) {
        return (digest, Err(errors));
    }
    let bindings = match state(&checked.config) {
        Ok(b) => b,
        Err(e) => return (digest, Err(e)),
    };
    match config::resolve(Arc::new(checked.config), &bindings) {
        Ok(r) => (digest, Ok((r, checked.warnings))),
        Err(e) => (digest, Err(e)),
    }
}

async fn validate(seq: u64, path: &std::path::Path, running: ReloadContext) -> ReloadOutcome {
    let path_owned = path.to_owned();
    let ReloadContext {
        structural,
        state_dir,
        nft_path,
        local_addresses,
        bindings,
        if_digest,
        links,
        bridge_vlans,
        ppp_clock,
        network_manager,
    } = running;
    let observed = links.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        let (digest, result) = validate_file(
            &path_owned,
            Some(&structural),
            Some(&state_dir),
            |_| Ok(bindings),
            if_digest.as_deref(),
            &crate::subprocess::inherited_descriptors(),
        );
        let result = result.and_then(|(new, warnings)| {
            // FR-PROBE-2 against the downlinks the proposed configuration
            // identifies in the view (FR-DISC-1).
            let identification = crate::identify::identify(&new, &observed, &std::collections::BTreeMap::new());
            let targets = checks::targets(&local_addresses, &new, &identification);
            if targets.has_errors() {
                return Err(targets.items);
            }
            let endpoints = crate::api::endpoints(&new).map_err(|e| {
                vec![Diagnostic::error(
                    Code::AccountInvalid,
                    Object::setting("api"),
                    "api",
                    e.clone(),
                    format!(
                        "Create the group, or name an existing group in api.group (and api.status_group), then reload again. Why: PolyWAN gives this group access to its API socket, so it must exist and be readable: {e}."
                    ),
                )]
            })?;
            Ok((new, endpoints, warnings))
        });
        (digest, result)
    })
    .await;
    let (digest, loaded) = match loaded {
        Ok(l) => l,
        Err(e) => (
            None,
            Err(vec![Diagnostic::not_checked(format!(
                "the validation task failed: {e}"
            ))]),
        ),
    };
    let reject = |errors: Vec<Diagnostic>, running_flowtables| ReloadOutcome {
        seq,
        digest: digest.clone(),
        result: Err(errors),
        running_flowtables,
    };
    let (new, endpoints, warnings) = match loaded {
        Ok(c) => c,
        Err(e) => return reject(e, None),
    };
    // FR-CT-2: inspect against the running configuration, and refuse a
    // proposed configuration that would match.
    let listing = nftctl::flowtables(&nft_path).await;
    let proposed = if new.firewall.nft_path == nft_path {
        listing.clone()
    } else {
        nftctl::flowtables(&new.firewall.nft_path).await
    };
    match proposed {
        Ok(r) => {
            // The proposed configuration's PPP devices, identified for it.
            let identification = crate::identify::identify(&new, &links, &BTreeMap::new());
            let ppp =
                crate::offload::PppOnce::read(&new, &identification, &links, ppp_clock, async { network_manager })
                    .await;
            let below = checks::below_configured(&new, &identification, &ppp.inputs(&links, &bridge_vlans));
            let found = checks::flowtables(&r, &new, &identification, &below);
            if found.has_errors() {
                return reject(found.items, Some(listing));
            }
        }
        Err(e) => {
            return reject(
                vec![Diagnostic::not_checked(format!("cannot inspect the flowtables: {e}"))],
                Some(listing),
            );
        }
    }
    // FR-GRP-1: a reload with groups tests them in this sandbox; a
    // transient failure (a system manager that answers nothing included)
    // rejects it, a missing feature only with terminal policies on a slice
    // or an application.
    let groups = crate::groups::check::check(&new, crate::groups::runtime::Invocation::Reload).await;
    if let Some(r) = groups.reload_refusal() {
        let (summary, m) = match r {
            crate::groups::check::Refusal::Missing(m) => (
                "groups are unavailable, and this configuration's terminal policies need them",
                m,
            ),
            crate::groups::check::Refusal::Transient(m) => {
                ("groups could not be checked now, so the reload is refused", m)
            }
        };
        let detail = format!("{}.", crate::groups::report::capitalised(&m));
        return reject(
            vec![Diagnostic::error(
                Code::GroupsUnavailable,
                Object::daemon(),
                "",
                summary,
                detail,
            )],
            Some(listing),
        );
    }
    // FR-CFG-15, FR-GRP-2: what the system manager shows of the unit
    // groups.
    let (refused, notes): (Vec<Diagnostic>, Vec<Diagnostic>) =
        groups.online.iter().cloned().partition(Diagnostic::is_error);
    if !refused.is_empty() {
        return reject(refused, Some(listing));
    }
    let mut warnings = warnings;
    warnings.extend(notes);
    let files = crate::endpoints::read_files(&new).await;
    ReloadOutcome {
        seq,
        digest,
        result: Ok(Validated {
            config: Box::new(new),
            endpoints,
            warnings,
            files,
            groups: Some(groups),
        }),
        running_flowtables: Some(listing),
    }
}

async fn nft_lane(mut jobs: mpsc::Receiver<NftJob>, done: mpsc::Sender<Item>) {
    while let Some(job) = jobs.recv().await {
        let report = match job {
            NftJob::Apply {
                seq,
                nft,
                change,
                phases,
            } => {
                // The fault-injection step of the nftables operation
                // (AS-27; a replacement carrying the offload objects named
                // apart, AS-74; each phase of a change applied in two
                // phases named after it). A retirement keeps the structure
                // listed; a removal is read back whatever its outcome,
                // since `ENOENT` may mean that nothing was installed
                // (FR-OFL-9), and so is every failure of a change applied
                // in two phases (Codex PK11B-T5); other changes when they
                // succeed.
                let (step, read_back) = match &change {
                    crate::nft::Change::Replace(t) if t.flowtable.is_some() => (
                        format!("{} with the offload objects", crate::reconcile::Op::ApplyNft),
                        None,
                    ),
                    crate::nft::Change::Replace(_) => (crate::reconcile::Op::ApplyNft.to_string(), None),
                    crate::nft::Change::Elements(..) => ("apply the nftables elements".to_owned(), None),
                    crate::nft::Change::Retire(_) => ("retire the offload objects".to_owned(), Some(false)),
                    crate::nft::Change::RemoveOffload => ("remove the offload objects".to_owned(), Some(true)),
                    // Read back at its success: the table's structure changed
                    // (Codex PK11B-T85).
                    crate::nft::Change::Offload { .. } => ("change the offload objects".to_owned(), None),
                };
                let TwoPhases {
                    result,
                    removed,
                    fenced,
                } = match phases {
                    Phases::Two { barrier } if change.carries_offload() => {
                        two_phases(&nft, &change, &step, barrier).await
                    }
                    _ => TwoPhases {
                        result: run_step(&nft, &step, |now| change.render(now)).await,
                        removed: false,
                        fenced: false,
                    },
                };
                let two = matches!(phases, Phases::Two { .. });
                let listing = if read_back.unwrap_or(result.is_ok()) || (two && result.is_err()) {
                    Some(nftctl::table(&nft).await)
                } else {
                    None
                };
                Done::NftApplied {
                    seq,
                    result,
                    listing,
                    removed,
                    fenced,
                }
            }
        };
        if done.send(report.into()).await.is_err() {
            return;
        }
    }
}

/// One `nft` run of the nftables lane: held and fault-injected under
/// `step` (test hooks), rendered right before it runs (FR-KS-7).
async fn run_step(nft: &Path, step: &str, render: impl FnOnce(u64) -> Result<String, String>) -> Result<(), String> {
    crate::test_hooks::hold_nft(step).await;
    let text = crate::test_hooks::step(step)
        .map_err(|e| e.to_string())
        .and_then(|()| crate::state::boottime_ms().map_err(|e| format!("reading CLOCK_BOOTTIME: {e}")))
        .and_then(render);
    match text {
        Ok(t) => nftctl::apply(nft, &t)
            .await
            .and_then(|()| crate::test_hooks::after(step).map_err(|e| e.to_string())),
        Err(e) => Err(e),
    }
}

/// A change carrying the offload objects applied in two phases
/// ([`crate::nft::Phase`], FR-OFL-5 as amended): the removal, whose `nft`
/// exits only once the old flowtable is destroyed; on a kernel whose flush
/// is conditional the barrier, retried once (Codex PK11B-T12: admission
/// stays off meanwhile); then the installation. Between the runs the State
/// judges each child's transactions ([`nftctl::fence`]); a fence that
/// fails stops the change. Returns the outcome, whether the removal
/// committed before a later failure, and whether the old flowtable's
/// destruction is known complete (the removal's `nft` exited on a kernel
/// whose flush is unconditional, or the barrier committed): when not, the
/// next change carrying the objects keeps the barrier (Codex PK11B-T16).
async fn two_phases(nft: &Path, change: &crate::nft::Change, step: &str, barrier: bool) -> TwoPhases {
    use crate::nft::Phase;
    let started = std::time::Instant::now();
    let name = |p: Phase| format!("{step}: {}", p.word());
    let failed = |e: String, removed: bool| TwoPhases {
        result: Err(e),
        removed,
        fenced: false,
    };
    if let Err(e) = run_step(nft, &name(Phase::Removal), |now| {
        change.render_phase(Phase::Removal, now)
    })
    .await
    {
        return failed(e, false);
    }
    let removal = started.elapsed();
    if let Err(e) = nftctl::fence().await {
        return failed(e, true);
    }
    if barrier {
        let mut outcome = Err(String::new());
        for _ in 0..2 {
            outcome = run_step(nft, &name(Phase::Barrier), |now| {
                change.render_phase(Phase::Barrier, now)
            })
            .await;
            if let Err(e) = nftctl::fence().await {
                return failed(e, true);
            }
            if outcome.is_ok() {
                break;
            }
        }
        if let Err(e) = outcome {
            return failed(
                format!("the barrier after the offload objects' removal failed: {e}"),
                true,
            );
        }
    }
    let installing = started.elapsed();
    let result = run_step(nft, &name(Phase::Installation), |now| {
        change.render_phase(Phase::Installation, now)
    })
    .await;
    tracing::debug!(
        removal_ms = removal.as_millis(),
        barrier_ms = (installing - removal).as_millis(),
        installation_ms = (started.elapsed() - installing).as_millis(),
        "offload objects applied in two phases"
    );
    TwoPhases {
        removed: result.is_err(),
        result,
        fenced: true,
    }
}

/// The outcome of [`two_phases`].
struct TwoPhases {
    result: Result<(), String>,
    removed: bool,
    fenced: bool,
}

/// The inspection lane: the read-only listings, one at a time, never
/// ahead of or behind an application on the nftables lane.
async fn inspect_lane(mut jobs: mpsc::Receiver<InspectJob>, done: mpsc::Sender<Item>) {
    while let Some(job) = jobs.recv().await {
        let report = match job {
            InspectJob::Inspect { seq, nft } => {
                let (table, names) = nftctl::bracketed_names(nftctl::table(&nft)).await;
                let generation = nftctl::generation().await;
                let ruleset = nftctl::ruleset(&nft).await;
                let scan = match &ruleset {
                    Ok(r) => Some(nftctl::scan_sources(&nft, r, generation).await),
                    Err(_) => None,
                };
                Done::NftInspected {
                    seq,
                    table,
                    ruleset,
                    scan,
                    names,
                }
            }
            InspectJob::Counters {
                seq,
                nft,
                chains,
                record,
            } => Done::NftCounters {
                seq,
                counters: nftctl::counters(&nft, record).await,
                chains: if chains { Some(nftctl::chains(&nft).await) } else { None },
            },
        };
        if done.send(report.into()).await.is_err() {
            return;
        }
    }
}

/// The WireGuard lane: one read at a time, each within its deadline, on a
/// socket made again after any failure.
async fn wireguard_lane(mut jobs: mpsc::Receiver<crate::overlay::track::Job>, done: mpsc::Sender<Item>) {
    use crate::netlink::wireguard::{ReadError, Reader};
    let mut reader: Option<Reader> = None;
    while let Some(job) = jobs.recv().await {
        let result = match reader.take().map_or_else(Reader::new, Ok) {
            Ok(mut r) => {
                // The settings alone when the peers cannot be read (the
                // tracker then holds the peers unknown, FR-ROUTE-7).
                let result = if job.peers {
                    let (result, peers_failed) = r.read_or_settings(job.ifindex).await;
                    if let Some(e) = peers_failed {
                        tracing::warn!(overlay = %job.interface, "reading the WireGuard device's peers: {e}");
                    }
                    result
                } else {
                    r.read(job.ifindex, false).await
                };
                reader = Some(r);
                result
            }
            Err(e) => Err(ReadError::Io(e.to_string())),
        };
        if done.send(Done::Wireguard { job, result }.into()).await.is_err() {
            return;
        }
    }
}

/// The conntrack lane: one job at a time (design note 10 D3).
async fn conntrack_lane(mut jobs: mpsc::Receiver<CtJob>, done: mpsc::Sender<Item>) {
    while let Some(job) = jobs.recv().await {
        let report = match job {
            CtJob::Clear { seq, bit, nft, cancel } => Done::Cleared {
                seq,
                result: crate::flows::clear(bit, &nft, &cancel).await,
            },
            CtJob::Reset { seq, plan, cancel } => Done::Reset {
                seq,
                result: crate::flows::reset(&plan, &cancel).await,
            },
            CtJob::Recover { seq, plan, cancel } => Done::Recovered {
                seq,
                result: crate::flows::recover(&plan, &cancel).await,
            },
            CtJob::Sweep {
                seq,
                value,
                mask,
                cancel,
            } => Done::Swept {
                seq,
                result: crate::flows::sweep(value, mask, &cancel).await,
            },
            CtJob::Transport {
                seq,
                listen_port,
                endpoints,
                router,
                cancel,
            } => Done::Transport {
                seq,
                result: crate::flows::transport(listen_port, &endpoints, &router, &cancel).await,
            },
        };
        if done.send(report.into()).await.is_err() {
            return;
        }
    }
}

async fn persist_lane(
    mut jobs: mpsc::Receiver<PersistJob>,
    done: mpsc::Sender<Item>,
    dir: StateDir,
    mut manifest: Manifest,
) {
    let mut queue: VecDeque<PersistJob> = VecDeque::new();
    let mut checkpoint: Option<Box<Checkpoint>> = None;
    loop {
        // Everything already queued, sorted: administrative jobs in order,
        // checkpoints only the latest, after them.
        while let Ok(job) = jobs.try_recv() {
            match job {
                PersistJob::Checkpoint(c) => checkpoint = Some(c),
                job => queue.push_back(job),
            }
        }
        let job = match queue.pop_front() {
            Some(job) => job,
            None => match checkpoint.take() {
                Some(c) => PersistJob::Checkpoint(c),
                None => match jobs.recv().await {
                    Some(job) => job,
                    None => return,
                },
            },
        };
        let dir2 = dir.clone();
        // Lent to the job and taken back: a job that panics ends the lane.
        let run = tokio::task::spawn_blocking(move || persist(job, &dir2, manifest)).await;
        let report = match run {
            Ok((report, m)) => {
                manifest = m;
                report
            }
            // IMPL-8: a job that panics is a defect; the lane ends, and with
            // it the daemon (FR-REC-7).
            Err(e) => {
                error!("persistence job failed: {e}");
                return;
            }
        };
        if let Some(report) = report
            && done.send(report.into()).await.is_err()
        {
            return;
        }
    }
}

/// Runs one job on the blocking pool; returns its report and the lane's
/// manifest, changed or not.
fn persist(job: PersistJob, dir: &StateDir, mut manifest: Manifest) -> (Option<Done>, Manifest) {
    crate::test_hooks::slow_persistence();
    match job {
        PersistJob::Sysctls {
            seq,
            ifindex,
            scope,
            mut settings,
            manage,
            repair,
        } => {
            if repair {
                settings.retain(|s| !sysctl::FORWARDING.contains(&s.key.as_str()));
            }
            let result = match (&scope, ifindex) {
                (SysctlScope::Interface(name), Some(i)) if !sysctl::is_device(name, i) => {
                    Err(format!("{name} is no longer the device the settings are for"))
                }
                _ => apply_sysctls(&scope, ifindex, &settings, manage, dir, &mut manifest),
            }
            .map(|changed| if repair { changed } else { Vec::new() });
            (
                Some(Done::Sysctls {
                    seq,
                    scope,
                    result,
                    manifest: manifest.clone(),
                }),
                manifest,
            )
        }
        PersistJob::Bind { seq, config, drain } => {
            let conflicts: Vec<String> = manifest.check(&config).iter().map(ToString::to_string).collect();
            if !conflicts.is_empty() {
                return (
                    Some(Done::Bound {
                        seq,
                        result: Err(conflicts),
                        manifest: manifest.clone(),
                    }),
                    manifest,
                );
            }
            let mut bound = manifest.clone();
            if let Err(e) = bound
                .bind(&config)
                .map_err(|e| e.to_string())
                .and_then(|()| dir.write_manifest(&bound).map_err(|e| e.to_string()))
            {
                return (
                    Some(Done::Bound {
                        seq,
                        result: Err(vec![e]),
                        manifest: manifest.clone(),
                    }),
                    manifest,
                );
            }
            // The bindings are recorded (write-ahead) whatever follows.
            let result = match drain.map(|d| dir.write_drain(&d)) {
                Some(Err(e)) => Err(vec![e.to_string()]),
                _ => Ok(()),
            };
            (
                Some(Done::Bound {
                    seq,
                    result,
                    manifest: bound.clone(),
                }),
                bound,
            )
        }
        PersistJob::Relinquish { seq, keys } => {
            let mut failures = Vec::new();
            let before = manifest.clone();
            let h = sysctl::relinquish(&mut manifest, &keys, sysctl::read, sysctl::write);
            for k in &h.restored {
                info!("restored {} (no longer managed)", sysctl::dotted(k));
            }
            for k in &h.released {
                info!(
                    "{} left as it is: changed since PolyWAN set it, or gone",
                    sysctl::dotted(k)
                );
            }
            for (k, e) in h.failed {
                failures.push(format!("{}: {e}", sysctl::dotted(k)));
            }
            if let Err(e) = dir.write_manifest(&manifest) {
                failures.push(format!("manifest: {e}"));
                // The file still lists the keys: they stay recorded, so the
                // retry writes it again (a key restored meanwhile no longer
                // holds PolyWAN's value and is released then).
                manifest = before;
            }
            let result = if failures.is_empty() {
                Ok(())
            } else {
                Err(failures.join("; "))
            };
            (
                Some(Done::Relinquished {
                    seq,
                    result,
                    manifest: manifest.clone(),
                }),
                manifest,
            )
        }
        PersistJob::Names {
            seq,
            last_names,
            renames,
        } => {
            let mut named = manifest.clone();
            named.last_names.extend(last_names);
            for batch in &renames {
                sysctl::rename(&mut named, batch);
            }
            // Recorded only once written: a failure is owed again.
            let result = dir.write_manifest(&named).map_err(|e| e.to_string());
            if result.is_ok() {
                manifest = named;
            }
            (
                Some(Done::Named {
                    seq,
                    result,
                    manifest: manifest.clone(),
                }),
                manifest,
            )
        }
        PersistJob::Drain { seq, state } => {
            let result = crate::test_hooks::step("persist drain")
                .map_err(|e| e.to_string())
                .and_then(|()| dir.write_drain(&state).map_err(|e| e.to_string()));
            (Some(Done::Drained { seq, result }), manifest)
        }
        PersistJob::Forget {
            seq,
            kind,
            name,
            config,
        } => {
            let result = forget(dir, &mut manifest, kind, &name, &config, crate::groups::pins::dir());
            let report = Done::Forgotten {
                seq,
                result,
                manifest: manifest.clone(),
            };
            (Some(report), manifest)
        }
        PersistJob::Release {
            seq,
            key,
            number,
            since,
        } => {
            let result = release(dir, &mut manifest, &key, number, &since);
            let report = Done::Released {
                seq,
                result,
                manifest: manifest.clone(),
            };
            (Some(report), manifest)
        }
        PersistJob::Window { seq, record } => {
            // The fault-injection step of AS-70's failed write.
            let result = crate::test_hooks::step("persist the window record")
                .map_err(|e| e.to_string())
                .and_then(|()| dir.write_window(&record).map_err(|e| e.to_string()));
            (Some(Done::WindowWritten { seq, result }), manifest)
        }
        PersistJob::Overlays(o) => {
            let result = dir.write_overlays(&o).map_err(|e| e.to_string());
            (Some(Done::OverlaysWritten { result }), manifest)
        }
        PersistJob::Checkpoint(c) => {
            if let Err(e) = dir.write_checkpoint(&c) {
                warn!("health checkpoint: {e}");
            }
            (None, manifest)
        }
        PersistJob::GatewayWarning { path, interface, delay } => {
            let causes = checks::gateway_causes(&interface, sysctl::read);
            (
                Some(Done::GatewayMissing {
                    path,
                    interface,
                    delay,
                    causes,
                }),
                manifest,
            )
        }
    }
}

/// Releases an uplink's id once its label clear completed (FR-MARK-4):
/// only the clear recorded with `number` and `since`, the manifest written;
/// `manifest` changes only when the write succeeded.
pub fn release(dir: &StateDir, manifest: &mut Manifest, key: &str, number: u8, since: &str) -> Result<(), String> {
    let mut changed = manifest.clone();
    changed.release_cleared(key, number, since)?;
    dir.write_manifest(&changed).map_err(|e| e.to_string())?;
    *manifest = changed;
    Ok(())
}

/// Removes group `number`'s pins under `dir` (FR-MARK-4: before its
/// number is released), by unlinking: its links detach with their last
/// reference. Other files are left (INV-7).
fn remove_group_pins(dir: &Path, number: u8) -> Result<(), String> {
    use crate::groups::pins::{self, Name};
    let (_, left) = pins::remove_where(dir, |n| matches!(n, Name::Group { group, .. } if group.get() == number))
        .map_err(|e| e.to_string())?;
    if left.is_empty() { Ok(()) } else { Err(left.join("; ")) }
}

/// `forget KIND NAME` (FR-MARK-4), online in the persistence lane and
/// offline under the instance lock: eligibility from the configuration's
/// keys (no resolution, so that a capacity refusal never prevents the
/// forget that resolves it), then the manifest written before the answer.
/// An uplink's label clear is recorded durably and stays pending, its id
/// reserved, until the caller's clear completes (design note 10 D6); a
/// group's pinned links are removed first, and it is released only once
/// none remains (FR-GRP-1, FR-MARK-4). `manifest` changes only when the
/// write succeeded.
pub fn forget(
    dir: &StateDir,
    manifest: &mut Manifest,
    kind: BindingKind,
    name: &str,
    config: &Config,
    pins: &Path,
) -> Result<ForgetAnswer, (ErrorCode, String)> {
    let internal = |e: String| (ErrorCode::Internal, e);
    let mut changed = manifest.clone();
    let now = crate::events::now_rfc3339();
    let outcome = changed.forget(kind, name, config, &now)?;
    let answer = |result, number: u8, reason: Option<String>| ForgetAnswer {
        result,
        kind,
        name: name.to_owned(),
        number: number.into(),
        reason,
        cleared: None,
        sockets_left: None,
    };
    if kind == BindingKind::Group
        && let Forgotten::Released { number } = outcome
        && let Err(left) = remove_group_pins(pins, number)
    {
        return Ok(answer(
            ForgetResult::Incomplete,
            number,
            Some(format!(
                "the group's pinned links under {} cannot all be removed ({left}); the number stays reserved: run forget again",
                pins.display()
            )),
        ));
    }
    if changed != *manifest {
        crate::test_hooks::step("forget: write the manifest").map_err(|e| internal(e.to_string()))?;
        dir.write_manifest(&changed).map_err(|e| internal(e.to_string()))?;
        *manifest = changed;
    }
    Ok(match outcome {
        Forgotten::Released { number } => answer(ForgetResult::Released, number, None),
        Forgotten::Pending { number } => {
            // The clear follows the durable record: a crash here leaves it
            // pending and the id reserved (AS-76's interruption). The
            // caller runs it (design note 10 D6): `incomplete` without a
            // reason until then.
            crate::test_hooks::step("forget: clear labels").map_err(|e| internal(e.to_string()))?;
            answer(ForgetResult::Incomplete, number, None)
        }
    })
}

/// The settings of one scope: baselines recorded and written before the
/// values (write-ahead, IMPL-5); without management, differences are
/// warnings only (§4.6). Returns the keys set.
fn apply_sysctls(
    scope: &SysctlScope,
    ifindex: Option<u32>,
    settings: &[Setting],
    manage: bool,
    dir: &StateDir,
    manifest: &mut Manifest,
) -> Result<Vec<String>, String> {
    let read = |key: &str| match (scope, ifindex) {
        (SysctlScope::Interface(name), Some(i)) => sysctl::read_device(key, name, i),
        _ => sysctl::read(key),
    };
    let diffs = match sysctl::differences(settings, read) {
        Ok(diffs) => diffs,
        // Only checked, never a prerequisite of readiness.
        Err(e) if !manage => {
            warn!("checking sysctls: {e} (manage_sysctls = false)");
            return Ok(Vec::new());
        }
        Err(e) => return Err(e.to_string()),
    };
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    if !manage {
        for d in diffs {
            warn!(
                "{} is {}, PolyWAN needs {} (manage_sysctls = false)",
                d.setting.display(),
                d.current,
                d.setting.value
            );
        }
        return Ok(Vec::new());
    }
    let mut recorded = manifest.clone();
    sysctl::record(&mut recorded, &diffs);
    if recorded != *manifest {
        dir.write_manifest(&recorded).map_err(|e| e.to_string())?;
        *manifest = recorded;
    }
    crate::test_hooks::step(format_args!("set sysctls ({scope})")).map_err(|e| e.to_string())?;
    let mut set = Vec::new();
    for d in diffs {
        let written = match (scope, ifindex) {
            (SysctlScope::Interface(name), Some(i)) => sysctl::write_device(&d.setting.key, d.setting.value, name, i),
            _ => sysctl::write(&d.setting.key, d.setting.value),
        };
        written.map_err(|e| format!("{}: {e}", d.setting.display()))?;
        info!("set {} = {} (was {})", d.setting.display(), d.setting.value, d.current);
        set.push(d.setting.key);
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, text: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("polywan-worker-{}-{name}", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p
    }

    /// FR-CFG-18: the file on disk as a full reconciliation reads it:
    /// valid with its digest, invalid with its first problem, or missing.
    #[test]
    fn the_file_on_disk_is_read_and_validated_offline() {
        let text = b"[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n";
        let valid = file("valid.toml", text);
        let c = config_file(&valid, "", None);
        assert_eq!(c.state, FileState::Valid(config::digest(text)));
        assert_eq!(c.default_digest, None);
        let invalid = file("invalid.toml", b"[[uplink]]\nname = \"a\"\nprioriy = 1\n");
        match config_file(&invalid, "", Some(&valid)).state {
            FileState::Invalid { problem, .. } => {
                assert!(problem.starts_with("line 3: prioriy: unknown key"), "{problem}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            config_file(&invalid, "", Some(&valid)).default_digest,
            Some(config::digest(text)),
            "the default path's file differs from the running one"
        );
        // The running configuration's file is not validated again.
        let digest = config::digest(&std::fs::read(&invalid).unwrap());
        assert_eq!(config_file(&invalid, &digest, None).state, FileState::Valid(digest));
        let missing = std::env::temp_dir().join("polywan-worker-missing.toml");
        assert!(matches!(
            config_file(&missing, "", None).state,
            FileState::Unreadable(_)
        ));
        for p in [valid, invalid] {
            let _ = std::fs::remove_file(p);
        }
    }

    /// FR-CFG-4: the structural settings a reload changes, by key.
    #[test]
    fn structural_changes_name_their_keys() {
        let a = config::resolved(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n",
        );
        let mut b = a.structural();
        b.table_base = 2000;
        assert_eq!(a.structural().changes(&b), ["routing.table_base"]);
        assert!(b.changes(&b).is_empty());
    }

    /// FR-CFG-9 (AS-58): a stale `if_digest` refuses the reload before
    /// anything else, the file's own validation included, with
    /// `digest_mismatch` and the digest of the bytes captured.
    #[test]
    fn as58_a_stale_digest_refuses_the_reload_first() {
        let p = file("stale.toml", b"x = 1\n");
        let (digest, r) = validate_file(&p, None, None, |_| Ok(Vec::new()), Some(&"0".repeat(64)), &[]);
        assert_eq!(digest, Some(config::digest(b"x = 1\n")));
        let e = r.err().unwrap();
        assert_eq!(e.len(), 1, "{e:?}");
        let findings: Vec<_> = e
            .iter()
            .filter_map(|d| d.finding(crate::doc::Channel::Reload, &p))
            .collect();
        crate::doc::testing::expect_code(&serde_json::to_value(findings).unwrap(), Code::DigestMismatch);
        // The current digest passes the condition: the file's own problems
        // follow.
        let (_, r) = validate_file(&p, None, None, |_| Ok(Vec::new()), digest.as_deref(), &[]);
        assert_eq!(r.err().unwrap()[0].code, Code::ConfigInvalid);
        let _ = std::fs::remove_file(p);
    }
}
