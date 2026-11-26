//! Running `nft` (IMPL-3): atomic application with a deadline and bounded
//! stderr capture, JSON listings and their normalisation (FR-REC-6).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use ipnet::IpNet;

use crate::model::Family;
use crate::nft::{self, TABLE};

pub const DEADLINE: Duration = Duration::from_secs(10);

/// How long an `nft` child killed at its deadline may take to be reaped.
const REAP: Duration = Duration::from_secs(5);

/// How long the pid of an `nft` child stays recognised as PolyWAN's after
/// its start: longer than [`DEADLINE`], so that every transaction it
/// committed is attributed to it (FR-OFL-5, design note 7 D10).
const OWN_FOR: Duration = Duration::from_secs(60);

/// One of PolyWAN's recent `nft` children: its pid (in PolyWAN's pid
/// namespace), its start, whether it writes a transaction, the
/// transactions decided at its retirement (those on its port in another
/// pid namespace, and those counted for it as a forking script's), those
/// reported as another process's at once while it was the only writing
/// child, and whether one carried its pid (initial pid namespace).
struct Child {
    pid: u32,
    start: std::time::Instant,
    writes: bool,
    port_hits: u32,
    seen: u32,
    unclaimed: u32,
    exact: bool,
}

/// In another pid namespace, the consecutive writing runs that succeeded
/// with no transaction on their port and one under another while they ran:
/// [`FORKED_AFTER`] of them recognise a forking script, since a displaced
/// port on every run is implausible (owner, 2026-10-24).
static STREAK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
const FORKED_AFTER: u32 = 3;

/// Whether `firewall.nft_path` was found to run `nft` as its child: its
/// next transactions are counted for it (night decision 12). Set by a
/// [`Retirement::Forked`], cleared by a [`Retirement::Exact`] and when the
/// path changes ([`forget_forking`]).
static FORKING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A new `firewall.nft_path`: how it runs `nft` is learnt again.
pub fn forget_forking() {
    FORKING.store(false, std::sync::atomic::Ordering::SeqCst);
    STREAK.store(0, std::sync::atomic::Ordering::SeqCst);
}

static OWN: std::sync::Mutex<Vec<Child>> = std::sync::Mutex::new(Vec::new());

/// Records an `nft` child before it can commit anything: it reads its
/// transaction from the standard input written after this.
fn own(pid: u32, writes: bool) {
    let now = std::time::Instant::now();
    if let Ok(mut v) = OWN.lock() {
        v.retain(|c| now.duration_since(c.start) < OWN_FOR);
        v.push(Child {
            pid,
            start: now,
            writes,
            port_hits: 0,
            seen: 0,
            unclaimed: 0,
            exact: false,
        });
    }
}

/// Where PolyWAN's ended `nft` children go (the Observer, PK7-D15), with
/// whether each succeeded.
static RETIRE: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<(u32, bool)>> = std::sync::OnceLock::new();

/// Retirements sent and not yet judged by [`retire`].
static IN_TRANSIT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether an ended child's retirement is on its way: until the State has
/// judged the transactions counted for it, no application starts, so that
/// a change counted for the child always precedes the replacement that
/// repairs it (PK7-D27).
pub fn retiring() -> bool {
    IN_TRANSIT.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// Woken when no retirement is in transit any more ([`fence`]).
static SETTLED: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();

fn settled() -> &'static tokio::sync::Notify {
    SETTLED.get_or_init(tokio::sync::Notify::new)
}

/// How long [`fence`] waits at most.
const FENCE: Duration = Duration::from_secs(10);

/// Waits until the State has judged every ended `nft` child's
/// transactions ([`retiring`] false): between the runs of one change applied
/// in phases, so that a transaction of the next child is never attributed
/// while the previous child's record is still there (Codex PK11B-T3: a
/// forking `nft_path` script, or a pid namespace of its own, would see two
/// writing children and count the change as another process's). Bounded:
/// past [`FENCE`] it fails and the change stops there: a retirement still
/// in transit may be a process group not yet reaped, which could still
/// commit (CG-R14), so no other run may start (Codex PK11B-T18).
pub async fn fence() -> Result<(), String> {
    let wait = async {
        loop {
            let notified = settled().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !retiring() {
                return;
            }
            notified.await;
        }
    };
    tokio::time::timeout(FENCE, wait)
        .await
        .map_err(|_| format!("an earlier nft run was not judged within {} s", FENCE.as_secs()))
}

/// The ended `nft` children, from now on: the Observer forwards their
/// transactions, then the State retires them ([`retire`]). Without a
/// receiver (the CLI) they are forgotten after [`OWN_FOR`].
pub fn retirements() -> tokio::sync::mpsc::UnboundedReceiver<(u32, bool)> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = RETIRE.set(tx);
    rx
}

/// Who committed a transaction on PolyWAN's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attribution {
    /// One of PolyWAN's `nft` children.
    Own,
    /// Another process.
    Other,
    /// Decided when the child whose port it carries ends ([`retire`]).
    Pending,
}

/// Who committed a transaction through the netlink port `port`, by the
/// process `pid` of the initial pid namespace (FR-OFL-5, FR-KS-8, PK7-D15).
/// In the initial pid namespace the pid identifies a child exactly: pids of
/// live processes are unique and a child is retired only once reaped
/// (PK7-D22). In another pid namespace (a container) PolyWAN knows its
/// children's pids there only, and netlink assigns the port from that pid
/// unless the port is taken, possibly by a process of yet another pid
/// namespace sharing the network namespace: a transaction carrying a live
/// child's pid as its port is counted for the child and decided when it
/// ends, since a child commits exactly one transaction when it writes and
/// succeeds, and none otherwise.
///
/// A transaction that neither identifies, while one writing child runs
/// that committed nothing under its own pid or port, is another process's
/// at once and noted on the child: a child that then succeeds with that one
/// transaction is a `firewall.nft_path` script that ran `nft` as its own
/// child ([`Retirement::Forked`]: at once in the initial pid namespace,
/// after [`FORKED_AFTER`] such runs in a row elsewhere). Once one is found,
/// such a transaction is counted for the child and decided at its
/// retirement instead, so that the script's changes are PolyWAN's
/// (FR-OFL-5, night decision 12); with an `nft` that replaces itself
/// nothing changes. After the child's own transaction, or with no or
/// several writing children, it is another process's at once.
pub fn attribute(port: u32, pid: u32) -> Attribution {
    attribute_in(
        initial_pid_namespace(),
        FORKING.load(std::sync::atomic::Ordering::SeqCst),
        port,
        pid,
    )
}

fn attribute_in(initial: bool, forking: bool, port: u32, pid: u32) -> Attribution {
    let now = std::time::Instant::now();
    let Ok(mut v) = OWN.lock() else {
        return Attribution::Other;
    };
    v.retain(|c| now.duration_since(c.start) < OWN_FOR);
    if initial {
        if let Some(c) = v.iter_mut().find(|c| c.pid == pid) {
            c.exact = true;
            return Attribution::Own;
        }
    } else if let Some(c) = v.iter_mut().find(|c| c.pid == port) {
        c.port_hits += 1;
        return Attribution::Pending;
    }
    let mut writing = v.iter_mut().filter(|c| c.writes && !c.exact && c.port_hits == 0);
    match (writing.next(), writing.next()) {
        (Some(c), None) if forking => {
            c.seen += 1;
            Attribution::Pending
        }
        (Some(c), None) => {
            c.unclaimed += 1;
            Attribution::Other
        }
        _ => Attribution::Other,
    }
}

/// What the transactions counted for an ended child were (PK7-D15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    /// None, or only its own.
    Own,
    /// Its own, which carried its pid (or its port, in another pid
    /// namespace): `nft_path` runs `nft` itself.
    Exact,
    /// One, from a writing child that succeeded without committing under
    /// its pid in the initial pid namespace: `nft_path` is a script that
    /// ran `nft` as its child (night decision 12). Its own (those before
    /// the script was recognised, already reported as another's, are undone
    /// by the replacement that follows). In another pid namespace, where one
    /// displaced port looks alike, only after [`FORKED_AFTER`] in a row.
    Forked,
    /// More than it committed: another process's among them.
    Other,
    /// One, from a writing child that failed or was killed: its own if it
    /// committed before failing, another process's otherwise.
    Uncertain,
}

/// Forgets an ended `nft` child, after its transactions were forwarded,
/// and judges those counted for it: a child commits one transaction when
/// it writes and succeeds, none when it lists, at most one when it writes
/// and fails (PK7-D15, PK7-D26). A child whose port was taken commits under
/// another one: its own transaction is then another process's to
/// [`attribute`], whose replacement of the table also undoes the change
/// counted for the child. A writing child that failed after a third
/// party's transaction was counted for it is [`Retirement::Uncertain`]:
/// the table is replaced again, the change neither counted nor reported
/// (only once a forking script was found, or in another pid namespace).
pub fn retire(pid: u32, succeeded: bool) -> Retirement {
    retire_learning(initial_pid_namespace(), pid, succeeded)
}

/// [`retire_in`], with what it tells of how `nft_path` runs `nft` kept
/// for the next transactions.
fn retire_learning(initial: bool, pid: u32, succeeded: bool) -> Retirement {
    let r = retire_in(initial, pid, succeeded);
    match r {
        Retirement::Forked => FORKING.store(true, std::sync::atomic::Ordering::SeqCst),
        Retirement::Exact => FORKING.store(false, std::sync::atomic::Ordering::SeqCst),
        _ => {}
    }
    r
}

fn retire_in(initial: bool, pid: u32, succeeded: bool) -> Retirement {
    // Without underflow: a retirement nobody sent (a test) counts none.
    let mut n = IN_TRANSIT.load(std::sync::atomic::Ordering::SeqCst);
    while n > 0 {
        match IN_TRANSIT.compare_exchange_weak(
            n,
            n - 1,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(_) => {
                if n == 1 {
                    settled().notify_waiters();
                }
                break;
            }
            Err(now) => n = now,
        }
    }
    let Ok(mut v) = OWN.lock() else {
        return Retirement::Own;
    };
    let Some(i) = v.iter().position(|c| c.pid == pid) else {
        return Retirement::Own;
    };
    let c = v.remove(i);
    let decided = c.port_hits + c.seen;
    let writer = c.writes && succeeded;
    let r = match (c.exact, decided) {
        (true, 0) => Retirement::Exact,
        (true, _) => Retirement::Other,
        (false, 1) if writer && c.port_hits == 1 => Retirement::Exact,
        (false, 1) if writer => Retirement::Forked,
        (false, 0) if writer && c.unclaimed == 1 && initial => Retirement::Forked,
        (false, 0) if writer && c.unclaimed == 1 => {
            let n = STREAK.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            return if n >= FORKED_AFTER {
                Retirement::Forked
            } else {
                Retirement::Own
            };
        }
        (false, 0) => Retirement::Own,
        (false, 1) if c.writes => Retirement::Uncertain,
        _ => Retirement::Other,
    };
    if c.writes {
        STREAK.store(0, std::sync::atomic::Ordering::SeqCst);
    }
    r
}

/// Whether PolyWAN runs in the initial pid namespace, whose inode number
/// is fixed (`PROC_PID_INIT_INO`).
fn initial_pid_namespace() -> bool {
    use std::os::unix::fs::MetadataExt;
    static INITIAL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *INITIAL.get_or_init(|| std::fs::metadata("/proc/self/ns/pid").is_ok_and(|m| m.ino() == 0xEFFF_FFFC))
}

/// The `nft` process groups PolyWAN started that have not ended yet, with
/// their deadlines (IMPL-12, Codex PK13-D3, PK13-D15): the State withholds
/// its heartbeat acknowledgement while one is past its deadline, a stuck
/// lane or an unkillable group holding every nftables change back.
static RUNNING: std::sync::Mutex<BTreeMap<u32, std::time::Instant>> = std::sync::Mutex::new(BTreeMap::new());

/// A group's entry in [`RUNNING`], removed when dropped: whatever owns the
/// group until it is confirmed gone holds it.
struct Tracked(u32);

impl Tracked {
    fn new(pid: u32, until: std::time::Instant) -> Tracked {
        RUNNING.lock().unwrap_or_else(|e| e.into_inner()).insert(pid, until);
        Tracked(pid)
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        RUNNING.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

/// Whether an `nft` process group PolyWAN started is still there past its
/// deadline (its lane kills it at the deadline, then waits for its group to
/// end).
pub fn overdue() -> bool {
    let now = std::time::Instant::now();
    RUNNING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .any(|until| *until < now)
}

/// Runs `nft` with arguments and optional standard input; returns stdout.
/// The binary's trust is verified right before each execution (FR-CFG-5).
pub async fn run(nft: &Path, args: &[&str], input: Option<&str>) -> Result<String, String> {
    run_within(nft, args, input, DEADLINE).await
}

/// [`run`] with a shorter deadline (the scanner's budget, Codex
/// PK11B-T53): the same supervised ending of the process group.
pub async fn run_within(nft: &Path, args: &[&str], input: Option<&str>, deadline: Duration) -> Result<String, String> {
    let trust = crate::checks::executable(nft, "firewall.nft_path");
    if trust.has_errors() {
        return Err(trust.errors().join("; "));
    }
    run_trusted(nft, args, input, deadline).await
}

/// [`run_within`] past the trust check.
async fn run_trusted(nft: &Path, args: &[&str], input: Option<&str>, deadline: Duration) -> Result<String, String> {
    let mut child = Command::new(nft)
        .args(args)
        // IMPL-10: only the daemon notifies systemd.
        .env_remove(crate::sdnotify::VARIABLE)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Its own process group: a script's `nft` child ends with it
        // (CG-R13).
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", nft.display()))?;
    let child_pid = child.id();
    if let Some(pid) = child_pid {
        own(pid, input.is_some());
    }
    let tracked = child_pid.map(|pid| Tracked::new(pid, std::time::Instant::now() + deadline));
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let work = async {
        if let (Some(mut i), Some(text)) = (stdin.take(), input) {
            i.write_all(text.as_bytes())
                .await
                .map_err(|e| format!("writing to nft: {e}"))?;
        }
        let mut out = Vec::new();
        let mut err = crate::subprocess::Captured::default();
        let read_out = async {
            if let Some(o) = stdout.as_mut() {
                let _ = o.read_to_end(&mut out).await;
            }
        };
        // Drained to its end, the first 64 KiB kept: a verbose nft never
        // blocks on a full pipe until the deadline.
        let read_err = async {
            crate::subprocess::drain(stderr.take(), &mut err).await;
        };
        tokio::join!(read_out, read_err);
        // Nothing of its process group may still commit once it is retired
        // (CG-R13): the group is killed once the child has exited and
        // before it is reaped, while its PID, so the group's number, cannot
        // be taken by another process (Mythos L16, as 19h C2 for hooks).
        let killed = match child_pid {
            Some(pid) if crate::subprocess::exited_unreaped(pid).await => {
                kill_group(pid);
                true
            }
            _ => false,
        };
        let status = child.wait().await.map_err(|e| format!("waiting for nft: {e}"))?;
        Ok::<_, String>((status, out, err.data, killed))
    };
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(deadline, work).await;
    tracing::debug!(args = ?args, elapsed = ?started.elapsed(), "nft ran");
    let succeeded = matches!(&outcome, Ok(Ok((status, _, _, _))) if status.success());
    let retire = child_pid.and_then(|pid| RETIRE.get().map(|tx| (pid, tx.clone())));
    if let Ok(Ok(_)) = outcome {
        // A script's `nft` left running was ended with the group (CG-R13);
        // without the unreaped wait (waitid failed), the reaped group is only
        // probed, never signalled by its number, which another group may
        // have taken (Mythos L16): what is left is tracked until it goes.
        let ended = match child_pid {
            Some(pid) => group_ended(pid).await,
            None => false,
        };
        if let Some(pid) = child_pid {
            let tx = retire.map(|(_, tx)| tx);
            if tx.is_some() {
                IN_TRANSIT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if !ended {
                // Tracked until its group is gone, also before the daemon's
                // retirer exists (Codex PK13A-C4).
                hold_retirement(tx, pid, succeeded, held(child, pid, true), tracked);
            } else if let Some(tx) = tx {
                send_retirement(&tx, pid, succeeded);
            }
        }
    } else {
        // A child that did not finish is ended and reaped before it is
        // retired: its transaction, committed or not, is then queued before
        // the retirement (PK7-D22). The ending runs apart, its retirement
        // counted in transit at once so that no application starts
        // meanwhile, and the caller has its error at the deadline (Codex
        // PK11B-T55: the scanner's budget). One that cannot be reaped
        // within [`REAP`] stays recognised until [`OWN_FOR`] passes.
        if let Some(pid) = child_pid {
            kill_group(pid);
        }
        let _ = child.start_kill();
        if retire.is_some() {
            IN_TRANSIT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        tokio::spawn(async move {
            let reaped = tokio::time::timeout(REAP, child.wait()).await.is_ok_and(|r| r.is_ok());
            // Killed above while not reaped: only probed from here on.
            let ended = reaped
                && match child_pid {
                    Some(pid) => group_ended(pid).await,
                    None => false,
                };
            if let Some(pid) = child_pid {
                let tx = retire.map(|(_, tx)| tx);
                if !ended {
                    hold_retirement(tx, pid, succeeded, held(child, pid, reaped), tracked);
                } else if let Some(tx) = tx {
                    send_retirement(&tx, pid, succeeded);
                }
            }
        });
    }
    match outcome {
        Err(_) => Err(format!("nft did not finish within {} ms", deadline.as_millis())),
        Ok(Err(e)) => Err(e),
        Ok(Ok((status, out, err, _))) if status.success() => {
            let _ = err;
            Ok(String::from_utf8_lossy(&out).into_owned())
        }
        Ok(Ok((status, _, err, _))) => Err(format!(
            "nft failed ({status}): {}",
            String::from_utf8_lossy(&err).trim()
        )),
    }
}

/// Kills the process group `pgid` (an `nft` child's own).
fn kill_group(pgid: u32) {
    if let Ok(g) = i32::try_from(pgid) {
        let _ = nix::sys::signal::killpg(nix::unistd::Pid::from_raw(g), nix::sys::signal::Signal::SIGKILL);
    }
}

/// Whether a process of the group `pgid` is left.
fn group_alive(pgid: u32) -> bool {
    i32::try_from(pgid).is_ok_and(|g| nix::sys::signal::killpg(nix::unistd::Pid::from_raw(g), None).is_ok())
}

/// Whether no process of the group `pgid` is left within [`REAP`], probed
/// only: the group was killed while its leader was not reaped. Once the
/// leader is reaped and the group empty, its number can be taken by another
/// process group, which a kill by number would reach (Mythos L16); while a
/// member is left, the number stays reserved.
async fn group_ended(pgid: u32) -> bool {
    let until = std::time::Instant::now() + REAP;
    loop {
        if !group_alive(pgid) {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Queues a retirement the caller counted in transit (the retirer takes
/// the count over).
fn send_retirement(tx: &tokio::sync::mpsc::UnboundedSender<(u32, bool)>, pid: u32, succeeded: bool) {
    if tx.send((pid, succeeded)).is_err() {
        IN_TRANSIT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        settled().notify_waiters();
    }
}

/// [`hold_retirement`]'s test for a child or group that outlived the reap
/// bound (CG-R14): it keeps killing both until the child is reaped, then
/// only probes the group (a kill by number after the reap could reach
/// another group, Mythos L16; the members were killed before it).
fn held(mut child: tokio::process::Child, pid: u32, mut reaped: bool) -> impl FnMut() -> bool + Send + 'static {
    move || {
        if !reaped {
            let _ = child.start_kill();
            kill_group(pid);
            reaped = matches!(child.try_wait(), Ok(Some(_)));
        }
        reaped && !group_alive(pid)
    }
}

/// Keeps a retirement in transit (when the daemon's retirer exists: `tx`)
/// while `gone` (which keeps killing) says
/// that something of the child can still commit, checked every second,
/// then sends it (CG-R14). Applications wait meanwhile ([`retiring`]): the
/// caller has counted it in transit. The group stays tracked as overdue
/// until then (IMPL-12).
fn hold_retirement(
    tx: Option<tokio::sync::mpsc::UnboundedSender<(u32, bool)>>,
    pid: u32,
    succeeded: bool,
    mut gone: impl FnMut() -> bool + Send + 'static,
    tracked: Option<Tracked>,
) {
    tracing::warn!(
        pid,
        "an nft process PolyWAN started outlived its deadline: nftables changes wait until it has ended"
    );
    tokio::spawn(async move {
        while !gone() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        drop(tracked);
        if let Some(tx) = tx {
            send_retirement(&tx, pid, succeeded);
        }
    });
}

/// Whether `family` is one of nftables' families.
fn bare_family(family: &str) -> bool {
    matches!(family, "ip" | "ip6" | "inet" | "arp" | "bridge" | "netdev")
}

/// Whether `name` reads as one bare identifier in an nft command, as
/// nft's scanner reads one: a letter, `_` or `.` first, then letters,
/// digits, `/`, `-`, `_` and `.`, at most 256 bytes (NFT_NAME_MAXLEN).
/// Anything else (a space, `;`, a quote) could make the argument another
/// command.
fn bare_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 256
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
}

/// Applies a transaction (`nft -f -`).
pub async fn apply(nft: &Path, transaction: &str) -> Result<(), String> {
    run(nft, &["-f", "-"], Some(transaction)).await.map(|_| ())
}

/// A listing of PolyWAN's table, split for the comparisons of FR-REC-6:
/// the structure, compared with the listing recorded after the last
/// replacement, and the elements of the runtime sets, compared with the
/// desired elements (design D10).
#[derive(Clone, Debug, PartialEq)]
pub struct Listing {
    pub structure: Value,
    pub elements: BTreeMap<String, Vec<Value>>,
}

impl Listing {
    /// Whether the table holds PolyWAN's flowtable: without it nothing is
    /// accelerated or admitted (a rule that adds to a flowtable keeps it
    /// from being deleted), which is what a removal's read-back verifies
    /// (FR-OFL-9).
    pub fn holds_flowtable(&self) -> bool {
        lists_flowtable(&self.structure)
    }
}

/// The objects of a JSON listing of `nft`: the entries of its `nftables`
/// array, none without one.
pub(crate) fn objects(listing: &Value) -> impl Iterator<Item = &Value> {
    listing.get("nftables").and_then(Value::as_array).into_iter().flatten()
}

/// `FAMILY TABLE NAME` of a listed object, its name read at `name` (a
/// rule's `chain`, a chain's or a flowtable's `name`); `?` for a part
/// missing.
pub(crate) fn place(o: &Value, name: &str) -> String {
    format!(
        "{} {} {}",
        o.get("family").and_then(Value::as_str).unwrap_or("?"),
        o.get("table").and_then(Value::as_str).unwrap_or("?"),
        o.get(name).and_then(Value::as_str).unwrap_or("?")
    )
}

/// Whether a JSON listing (of the table, or of the flowtables) shows
/// PolyWAN's flowtable.
pub fn lists_flowtable(listing: &Value) -> bool {
    objects(listing).filter_map(|o| o.get("flowtable")).any(ours)
}

/// What a JSON listing of PolyWAN's table holds, for FR-REC-8's inventory
/// of the table's kinds: each chain with its number of rules, and the
/// jumps (from chain, to chain), and the hook and priority of each base
/// chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    pub rules: BTreeMap<String, usize>,
    pub jumps: BTreeSet<(String, String)>,
    pub hooks: BTreeMap<String, (String, i64)>,
}

impl Inventory {
    pub fn of(listing: &Value) -> Inventory {
        let mut inv = Inventory::default();
        for o in objects(listing) {
            if let Some(chain) = o.get("chain")
                && let Some(name) = chain.get("name").and_then(Value::as_str)
            {
                inv.rules.entry(name.to_owned()).or_insert(0);
                if let (Some(hook), Some(prio)) = (
                    chain.get("hook").and_then(Value::as_str),
                    chain.get("prio").and_then(Value::as_i64),
                ) {
                    inv.hooks.insert(name.to_owned(), (hook.to_owned(), prio));
                }
            } else if let Some(rule) = o.get("rule")
                && let Some(chain) = rule.get("chain").and_then(Value::as_str)
            {
                *inv.rules.entry(chain.to_owned()).or_insert(0) += 1;
                for e in rule.get("expr").and_then(Value::as_array).into_iter().flatten() {
                    if let Some(to) = e.get("jump").and_then(|j| j.get("target")).and_then(Value::as_str) {
                        inv.jumps.insert((chain.to_owned(), to.to_owned()));
                    }
                }
            }
        }
        inv
    }

    /// Whether `from`, a base chain of `hook` at the filter priority
    /// (FR-KS-2), jumps to `to`, a chain with rules.
    pub fn dispatches(&self, hook: &str, from: &str, to: &str) -> bool {
        self.hooks
            .get(from)
            .is_some_and(|(h, p)| h == hook && *p == i64::from(nft::FILTER_PRIORITY))
            && self.jumps.contains(&(from.to_owned(), to.to_owned()))
            && self.rules.get(to).is_some_and(|n| *n > 0)
    }
}

/// Whether a listed flowtable object is PolyWAN's.
fn ours(f: &Value) -> bool {
    f.get("family").and_then(Value::as_str) == Some("inet")
        && f.get("table").and_then(Value::as_str) == Some(nft::TABLE)
        && f.get("name").and_then(Value::as_str) == Some(nft::FLOWTABLE)
}

/// A listed flowtable's devices: a single device is a string in the JSON
/// listing, several are an array (S2 F14).
fn devices_of(dev: Option<&Value>) -> Vec<String> {
    match dev {
        Some(Value::String(d)) => vec![d.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

/// The kernel's interfaces by index, read twice around `read`: `None`
/// unless both reads agree (FR-DISC-1's takeover, design note 12 "The
/// takeover barrier"). Agreeing reads do not prove that `read` saw the
/// same names (a rename away and back inside it), which [`devices_followed`]
/// then attributes conservatively (Codex PK12T-C4).
pub async fn bracketed_names<T>(read: impl std::future::Future<Output = T>) -> (T, Option<BTreeMap<u32, String>>) {
    // A blocking netlink dump, off the lanes' runtime (Codex PK12T-C6).
    async fn names() -> Option<BTreeMap<u32, String>> {
        tokio::task::spawn_blocking(|| {
            let list = nix::net::if_::if_nameindex().ok()?;
            Some(
                list.iter()
                    .map(|i| (i.index(), i.name().to_string_lossy().into_owned()))
                    .collect(),
            )
        })
        .await
        .ok()
        .flatten()
    }
    let before = names().await;
    let out = read.await;
    let after = names().await;
    if before.is_some() && before != after {
        tracing::debug!(
            "interface names changed during the table's listing: its flowtable's devices are judged as any change"
        );
    }
    (out, before.filter(|b| after.as_ref() == Some(b)))
}

/// Whether `listed`, PolyWAN's table as the kernel lists it, differs from
/// `recorded` only in its flowtable's devices, the kernel's own doing: Linux
/// 6.1 and 6.12 keep a flowtable on the devices it hooked, renamed or
/// deleted (measured), so the list shows exactly the current `names` of the
/// devices it was created with (`incarnations`, by index) that still exist.
/// Anything else (a device more or less, another name) is not (Codex
/// PK12T-C3, Fable PK12T-F6).
pub fn devices_followed(
    listed: &Value,
    recorded: &Value,
    incarnations: &BTreeMap<String, u32>,
    names: &BTreeMap<u32, String>,
) -> bool {
    // The listing with PolyWAN's flowtable's devices taken out, and them.
    fn masked(v: &Value) -> Option<(Value, BTreeSet<String>)> {
        let mut v = v.clone();
        let mut devices = None;
        for o in v.get_mut("nftables")?.as_array_mut()? {
            if o.get("flowtable").is_some_and(ours)
                && let Some(Value::Object(f)) = o.get_mut("flowtable")
            {
                devices = Some(devices_of(f.remove("dev").as_ref()).into_iter().collect());
            }
        }
        Some((v, devices?))
    }
    let (Some((l, listed_devices)), Some((r, _))) = (masked(listed), masked(recorded)) else {
        return false;
    };
    let expected: BTreeSet<String> = incarnations.values().filter_map(|i| names.get(i).cloned()).collect();
    l == r && listed_devices == expected
}

/// The normalised listing of PolyWAN's table, `None` if it does not exist.
pub async fn table(nft: &Path) -> Result<Option<Listing>, String> {
    match run(nft, &["-j", "list", "table", "inet", TABLE], None).await {
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("nft JSON: {e}"))?;
            Ok(Some(split(normalize(v))))
        }
        Err(e) if e.contains("No such file or directory") || e.contains("does not exist") => Ok(None),
        Err(e) => Err(e),
    }
}

/// The JSON listing of the flowtables only (FR-CT-2 runtime inspection): the
/// same objects as in the ruleset, without dumping large sets.
pub async fn flowtables(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "list", "flowtables"]).await
}

/// The JSON listing of the whole ruleset without the sets' elements
/// (read-only checks of the rules).
pub async fn ruleset(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "-t", "list", "ruleset"]).await
}

/// The raw tables of iptables-nft in `families`, as `iptables-nft-save -t
/// raw` writes them: the options of its `CT` targets, which `nft` shows
/// as opaque (FR-UDP-5). Best effort, bounded.
pub async fn iptables_raw(
    families: &std::collections::BTreeSet<crate::model::Family>,
) -> Result<Vec<(crate::model::Family, String)>, String> {
    let mut out = Vec::new();
    for f in families {
        let program = match f {
            crate::model::Family::V4 => "iptables-nft-save",
            crate::model::Family::V6 => "ip6tables-nft-save",
        };
        let spec = crate::subprocess::Spec {
            program: trusted_program(program)?,
            args: vec!["-t".into(), "raw".into()],
            env: Vec::new(),
            uid: 0,
            gid: 0,
            input: Vec::new(),
            capture_stdout: true,
            supervise_descendants: false,
            input_may_go_unread: true,
            timeout: std::time::Duration::from_secs(5),
        };
        let o = crate::subprocess::run(&spec).await;
        if !o.end.success() {
            return Err(format!("{program}: {} {}", o.end, o.stderr.escaped()));
        }
        // A partial listing may miss the rules sought (PK10-R10).
        if o.stdout.truncated {
            return Err(format!("{program}: the listing exceeds what is read"));
        }
        out.push((*f, saved_text(program, &o.stdout.data)?));
    }
    Ok(out)
}

/// What the offload scanner reads besides the ruleset (design note 11,
/// "11b session 7"): the named sets and verdict maps the rules reference,
/// iptables-nft's saved tables whose `xt` options matter, iptables-legacy's
/// tables and the loaded ebtables-legacy tables (owner O8, O9).
#[derive(Clone, Debug, Default)]
pub struct ScanSources {
    pub sets: Vec<Value>,
    pub nft_saved: Vec<(String, String, Result<String, String>)>,
    /// For each of `nft_saved`'s tables that could not be listed, the
    /// kernel's `xt` expressions of its rules (owner, 2026-11-03).
    pub nft_kernel: Vec<(String, String, Result<crate::netlink::nftables::TableXt, String>)>,
    pub legacy: Vec<(String, String, Result<String, String>)>,
    pub ebtables: Vec<(String, Result<String, String>)>,
    /// The places (`FAMILY TABLE`, `iptables-legacy TABLE`, …) whose rules
    /// this reading could not see whole: their earlier findings stand
    /// (Codex PK11B-T45).
    pub failed: Vec<String>,
}

/// The time all of a scan's other listings may take together (FR-OFL-8's
/// 1 s verdict, Codex PK11B-T47): what is left after it is unread.
const SCAN_BUDGET: Duration = Duration::from_millis(800);

/// A listing program found in the fixed search path, run as root only
/// once its file and every directory it resolves through pass the trust
/// check that `nft` gets (Mythos I7).
fn trusted_program(name: &str) -> Result<std::path::PathBuf, String> {
    let path = crate::subprocess::PATH
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
        .ok_or_else(|| format!("{name}: not found in {}", crate::subprocess::PATH))?;
    let trust = crate::checks::executable(&path, name);
    if trust.has_errors() {
        return Err(trust.errors().join("; "));
    }
    Ok(path)
}

/// A bounded run of a listing program: its output, or an error for a
/// failure, a truncated output or a diagnostic of rules it could not
/// decode (Codex PK11B-T30: `iptables-nft-save` prints a rule it failed to
/// convert, then reports the failure).
async fn listing(program: &str, args: &[&str], until: std::time::Instant) -> Result<String, String> {
    let left = until.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        return Err(format!("{program}: not read within the scan's time"));
    }
    let spec = crate::subprocess::Spec {
        program: trusted_program(program)?,
        args: args.iter().map(|a| (*a).into()).collect(),
        env: Vec::new(),
        uid: 0,
        gid: 0,
        input: Vec::new(),
        capture_stdout: true,
        supervise_descendants: false,
        input_may_go_unread: true,
        timeout: left,
    };
    let o = crate::subprocess::run(&spec).await;
    let stderr = o.stderr.escaped();
    if !o.end.success() {
        return Err(format!("{program}: {} {stderr}", o.end));
    }
    if o.stdout.truncated {
        return Err(format!("{program}: the listing exceeds what is read"));
    }
    if stderr.contains("Cannot decode") || stderr.contains("incompatible") || stderr.contains("unsupported") {
        return Err(format!("{program}: {stderr}"));
    }
    saved_text(program, &o.stdout.data)
}

/// A save's text, unreadable when it ends inside a quoted argument: the
/// rules after the quote could not be told apart (Mythos L12), so the
/// earlier findings stand.
fn saved_text(program: &str, data: &[u8]) -> Result<String, String> {
    let text = String::from_utf8_lossy(data).into_owned();
    if crate::nftscan::quote_left_open(&text) {
        return Err(format!("{program}: the listing ends inside a quoted argument"));
    }
    Ok(text)
}

/// The ruleset's generation ([`crate::netlink::nftables::generation`]),
/// read just before its listing so that a later read of its rules can tell
/// it shows the same ruleset; `None` when it cannot be read. The kernel
/// queues its answer while handling the request, so a short wait is enough
/// and keeps FR-OFL-8's 1 s verdict (Codex PK11B-T76).
pub async fn generation() -> Option<u32> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
    crate::netlink::nftables::generation(deadline).await.ok()
}

/// The scanner's other sources for `ruleset`, listed at `generation`
/// ([`generation`]) (FR-OFL-8). The legacy tables
/// are those the kernel lists for PolyWAN's namespace, so that no read
/// loads a module; ebtables-legacy has no such list, and reading a table
/// whose module is loaded creates it, empty, in PolyWAN's namespace when
/// only another namespace used it (owner O8). A table that
/// `ip{,6}tables-nft-save` cannot list (an error, or a table it calls
/// incompatible, which it reports with success) has the options of its
/// `xt` expressions read from the kernel instead, when its rules there are
/// still those of `generation` (owner, 2026-11-03).
pub async fn scan_sources(nft: &Path, ruleset: &Value, generation: Option<u32>) -> ScanSources {
    let until = std::time::Instant::now() + SCAN_BUDGET;
    let wanted = crate::offload::scan::json::wanted(ruleset);
    let mut out = ScanSources::default();
    for (family, table, name, map) in &wanted.sets {
        let kind = if *map { "map" } else { "set" };
        // Within the budget's remainder, ended like any `nft` run (Codex
        // PK11B-T50, T53).
        let left = until.saturating_duration_since(std::time::Instant::now());
        // nft joins its arguments into one script: another program's name
        // is never passed unless it is a bare identifier (Mythos L8).
        let read = if left.is_zero() || !bare_family(family) || !bare_name(table) || !bare_name(name) {
            None
        } else {
            run_within(nft, &["-j", "list", kind, family, table, name], None, left)
                .await
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
        };
        match read {
            Some(v) => out.sets.push(v),
            None => out.failed.push(format!("{family} {table}")),
        }
    }
    for (family, table) in &wanted.saves {
        let program = if family == "ip6" {
            "ip6tables-nft-save"
        } else {
            "iptables-nft-save"
        };
        let saved = listing(program, &["-t", table], until).await;
        let listed = saved
            .as_ref()
            .is_ok_and(|text| crate::offload::scan::save::parse(text).contains_key(table));
        if !listed {
            let kernel = kernel_xt(family, table, generation, until).await;
            // Unseen, whether the save failed or left the table out (Codex
            // PK11B-T75): its earlier findings stand.
            if let Err(e) = &kernel {
                tracing::debug!(family, table, error = e, "xt options not read from the kernel");
                out.failed.push(format!("{family} {table}"));
            }
            out.nft_kernel.push((family.clone(), table.clone(), kernel));
        }
        out.nft_saved.push((family.clone(), table.clone(), saved));
    }
    for (family, names, program) in [
        ("ip", "/proc/net/ip_tables_names", "iptables-legacy-save"),
        ("ip6", "/proc/net/ip6_tables_names", "ip6tables-legacy-save"),
    ] {
        // procfs and sysfs answer at once: no blocking worth a thread.
        let Ok(text) = std::fs::read_to_string(names) else {
            continue;
        };
        for table in text.split_whitespace() {
            let saved = listing(program, &["-t", table], until).await;
            if saved.is_err() {
                out.failed.push(format!(
                    "{} {table}",
                    crate::offload::scan::save::legacy_program(family)
                ));
            }
            out.legacy.push((family.to_owned(), table.to_owned(), saved));
        }
    }
    for table in ["filter", "nat", "broute"] {
        if std::fs::metadata(format!("/sys/module/ebtable_{table}")).is_ok() {
            let listed = listing("ebtables-legacy", &["-t", table, "-L"], until).await;
            if listed.is_err() {
                out.failed.push(format!("ebtables-legacy {table}"));
            }
            out.ebtables.push((table.to_owned(), listed));
        }
    }
    out
}

/// The `xt` expressions of the rules of iptables-nft's `table` in
/// `family` (`ip`, `ip6`) at `generation`, within the scan's budget.
async fn kernel_xt(
    family: &str,
    table: &str,
    generation: Option<u32>,
    until: std::time::Instant,
) -> Result<crate::netlink::nftables::TableXt, String> {
    use crate::netlink::nftables::{IPV4, IPV6, read_table_xt};
    let generation = generation.ok_or("the ruleset's generation is unknown")?;
    let family = if family == "ip6" { IPV6 } else { IPV4 };
    read_table_xt(family, table, generation, tokio::time::Instant::from_std(until))
        .await
        .map_err(|e| e.to_string())
}

/// The JSON listing of PolyWAN's named counters (FR-FW-7, FR-KS-6); with
/// `record`, of its whole table, for the records of rejected packets with
/// their counts as well (FR-KS-9): one `nft` run for both. Without the
/// kill switch the counters alone, a fraction of the table's listing.
pub async fn counters(nft: &Path, record: bool) -> Result<Value, String> {
    if record {
        json(nft, &["-j", "list", "table", "inet", TABLE]).await
    } else {
        json(nft, &["-j", "list", "counters", "table", "inet", TABLE]).await
    }
}

/// The JSON listing of every chain, without rules (FR-FW-7).
pub async fn chains(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "list", "chains"]).await
}

async fn json(nft: &Path, args: &[&str]) -> Result<Value, String> {
    let text = run(nft, args, None).await?;
    serde_json::from_str(&text).map_err(|e| format!("nft JSON: {e}"))
}

/// Removes the `metainfo` object and every `handle` (S2 F9) and zeroes the
/// counters (FR-REC-6): the listing of an identical table then compares
/// equal across replacements and while traffic flows.
pub fn normalize(mut v: Value) -> Value {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.remove("handle");
                if let Some(Value::Object(c)) = m.get_mut("counter") {
                    for k in ["packets", "bytes"] {
                        if let Some(x) = c.get_mut(k) {
                            *x = Value::from(0);
                        }
                    }
                }
                for x in m.values_mut() {
                    strip(x);
                }
            }
            Value::Array(a) => {
                a.retain(|x| x.get("metainfo").is_none());
                for x in a {
                    strip(x);
                }
            }
            _ => {}
        }
    }
    strip(&mut v);
    v
}

/// Moves the elements of the runtime sets (FR-FW-5) out of the structure,
/// and leaves those of the record sets (FR-KS-9) and of the evidence sets
/// (FR-OFL-4) out.
pub fn split(mut v: Value) -> Listing {
    let mut elements = BTreeMap::new();
    for o in v
        .get_mut("nftables")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let Some(Value::Object(set)) = o.get_mut("set") else {
            continue;
        };
        let Some(name) = set.get("name").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        // The kill switch's records (FR-KS-9) and the offload's evidence
        // (FR-OFL-4, FR-REC-6): what the ruleset wrote, and how much of it
        // (`count`, nft 1.1), are no part of the structure.
        if nft::record_set(&name) || nft::evidence_set(&name) {
            set.remove("elem");
            set.remove("count");
        } else if nft::runtime_set(&name) {
            let e = match set.remove("elem") {
                Some(Value::Array(a)) => a,
                Some(x) => vec![x],
                None => Vec::new(),
            };
            elements.insert(name, e);
        }
    }
    Listing { structure: v, elements }
}

/// A listed element in a comparable form: a mark, a family, or an address
/// interval (nft lists an interval set's elements as addresses, prefixes or
/// ranges, and may merge them).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Canonical {
    Mark(u64),
    Word(String),
    Interval(u128, u128),
}

/// A listed address: its value, and `true` for IPv4.
pub(crate) fn address(v: &Value) -> Option<(u128, bool)> {
    let a: IpAddr = v.as_str()?.parse().ok()?;
    Some(match a {
        IpAddr::V4(a) => (u128::from(u32::from(a)), true),
        IpAddr::V6(a) => (u128::from(a), false),
    })
}

/// A network's first and last addresses, as [`address`] gives them.
pub(crate) fn interval(net: &IpNet) -> (u128, u128) {
    match net {
        IpNet::V4(n) => (u128::from(u32::from(n.network())), u128::from(u32::from(n.broadcast()))),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// A listed window element: its family and its timeout in seconds, `None`
/// for a permanent element.
fn window_element(v: &Value) -> Option<(String, Option<u64>)> {
    match v.get("elem") {
        Some(e) => Some((
            e.get("val")?.as_str()?.to_owned(),
            e.get("timeout").and_then(Value::as_u64),
        )),
        None => Some((v.as_str()?.to_owned(), None)),
    }
}

fn canonical(v: &Value) -> Option<Canonical> {
    if let Some(inner) = v.get("elem") {
        return canonical(inner.get("val").unwrap_or(inner));
    }
    if let Some(n) = v.as_u64() {
        return Some(Canonical::Mark(n));
    }
    if let Some(p) = v.get("prefix") {
        let (a, v4) = address(&p["addr"])?;
        let len = u32::try_from(p["len"].as_u64()?).ok()?;
        let host = if v4 { 32 } else { 128 };
        let span = if len >= host { 0 } else { (1u128 << (host - len)) - 1 };
        return Some(Canonical::Interval(a & !span, a | span));
    }
    if let Some([a, b]) = v.get("range").and_then(Value::as_array).map(Vec::as_slice) {
        return Some(Canonical::Interval(address(a)?.0, address(b)?.0));
    }
    if let Some((a, _)) = address(v) {
        return Some(Canonical::Interval(a, a));
    }
    v.as_str().map(|s| Canonical::Word(s.to_owned()))
}

/// Adjacent and overlapping intervals merged, as nft may list them.
fn merged(mut v: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    v.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::new();
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// The runtime sets whose listed elements differ from the desired ones of
/// `desired` at `now_ms` (FR-REC-6, design D10): an element not desired is
/// drift (a third party opening a window included), a desired one missing
/// too, except a window element past its deadline (FR-KS-7), which the
/// kernel may still list or have removed.
pub fn element_drift(desired: &nft::Table, listed: &BTreeMap<String, Vec<Value>>, now_ms: u64) -> Vec<String> {
    let mut out = Vec::new();
    for set in desired.sets.iter().filter(|s| s.kind.runtime()) {
        let got: Option<Vec<Canonical>> = listed
            .get(&set.name)
            .map_or(Some(Vec::new()), |l| l.iter().map(canonical).collect());
        let Some(got) = got else {
            out.push(set.name.clone());
            continue;
        };
        let same = match set.kind {
            nft::SetKind::Window => {
                // A window element is its family and its timeout; only the
                // remaining time (`expires`) changes as it runs. An element
                // without the desired timeout (a permanent one, a longer
                // window) is drift (PK6-F2).
                let listed: Option<Vec<(String, Option<u64>)>> = listed
                    .get(&set.name)
                    .map_or(Some(Vec::new()), |l| l.iter().map(window_element).collect());
                let desired: Vec<(Family, u64, u64)> = set
                    .elements
                    .iter()
                    .filter_map(|e| match e {
                        nft::Element::Window {
                            family,
                            timeout_ms,
                            deadline_ms,
                        } => Some((*family, *timeout_ms, *deadline_ms)),
                        _ => None,
                    })
                    .collect();
                let matches = |(word, timeout): &(String, Option<u64>), (f, t, _): &(Family, u64, u64)| {
                    word == f.key() && timeout.is_some_and(|s| (s * 1000).abs_diff(*t) < 1000)
                };
                listed.is_some_and(|listed| {
                    listed.iter().all(|l| desired.iter().any(|d| matches(l, d)))
                        && desired
                            .iter()
                            .filter(|(_, _, deadline)| *deadline > now_ms)
                            .all(|d| listed.iter().any(|l| matches(l, d)))
                })
            }
            nft::SetKind::Addresses(_) => {
                let want = merged(
                    set.elements
                        .iter()
                        .filter_map(|e| match e {
                            nft::Element::Net(n) => Some(interval(n)),
                            _ => None,
                        })
                        .collect(),
                );
                let have = got.iter().map(|c| match c {
                    Canonical::Interval(a, b) => Some((*a, *b)),
                    _ => None,
                });
                have.collect::<Option<Vec<_>>>().is_some_and(|h| merged(h) == want)
            }
            // Never compared: the ruleset writes the records (FR-KS-9)
            // and the evidence (FR-OFL-4).
            nft::SetKind::Record { .. } | nft::SetKind::Evidence(_) => true,
            nft::SetKind::Mark | nft::SetKind::MarkIntervals | nft::SetKind::Ifname => {
                let want: BTreeSet<Canonical> = set
                    .elements
                    .iter()
                    .filter_map(|e| match e {
                        nft::Element::Mark(m) => Some(Canonical::Mark(u64::from(*m))),
                        _ => None,
                    })
                    .collect();
                got.into_iter().collect::<BTreeSet<_>>() == want
            }
        };
        if !same {
            out.push(set.name.clone());
        }
    }
    out
}

/// Whether a table listing assigns a path value: a rule that matches
/// `meta nfproto` `family` and `oifname` `interface` and sets the conntrack
/// mark to `value` within the mark field (FR-FW-2). nft rewrites the mask of
/// the operation, so only the value set is compared.
pub fn assigns(listing: &Value, family: &str, interface: &str, value: u32) -> bool {
    let matches = |expr: &Value, key: &str, right: &str| {
        expr["match"]["left"]["meta"]["key"] == key && expr["match"]["right"] == right
    };
    objects(listing)
        .filter_map(|o| o["rule"]["expr"].as_array())
        .any(|exprs| {
            exprs.iter().any(|e| matches(e, "nfproto", family))
                && exprs.iter().any(|e| matches(e, "oifname", interface))
                && exprs.iter().any(|e| {
                    e["mangle"]["key"]["ct"]["key"] == "mark" && e["mangle"]["value"]["|"][1] == u64::from(value)
                })
        })
}

/// Interfaces listed by flowtables, by table (FR-CT-2). A single device is
/// a string in the JSON listing, several are an array (S2 F14).
pub fn flowtable_devices(ruleset: &Value) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for o in objects(ruleset) {
        let Some(ft) = o.get("flowtable") else { continue };
        let name = place(ft, "name");
        v.extend(devices_of(ft.get("dev")).into_iter().map(|d| (name.clone(), d)));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The attribution tests share the registry of children and the count
    /// of retirements in transit: one at a time (CG-R17).
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// PK7-D15: in the initial pid namespace the committing pid decides at
    /// once; elsewhere a transaction carrying a child's pid as its port is
    /// decided when the child ends, by the count it committed.
    #[test]
    fn transactions_are_attributed_by_pid_or_by_count() {
        let _serial = serial();
        // Pids no other test registers.
        own(4_000_001, true);
        assert_eq!(attribute_in(true, false, 9, 4_000_001), Attribution::Own);
        assert_eq!(
            attribute_in(true, false, 4_000_001, 9),
            Attribution::Other,
            "a port alone"
        );
        assert_eq!(retire_in(true, 4_000_001, true), Retirement::Exact);
        // A writing child that succeeded: its one transaction.
        own(4_000_002, true);
        assert_eq!(attribute_in(false, false, 4_000_002, 7), Attribution::Pending);
        assert_eq!(retire_in(false, 4_000_002, true), Retirement::Exact);
        // One more on the same port: another process's.
        own(4_000_003, true);
        attribute_in(false, false, 4_000_003, 7);
        attribute_in(false, false, 4_000_003, 8);
        assert_eq!(retire_in(false, 4_000_003, true), Retirement::Other);
        // A failed writer may have committed; a listing never commits.
        own(4_000_004, true);
        attribute_in(false, false, 4_000_004, 7);
        assert_eq!(retire_in(false, 4_000_004, false), Retirement::Uncertain);
        own(4_000_005, false);
        attribute_in(false, false, 4_000_005, 7);
        assert_eq!(retire_in(false, 4_000_005, true), Retirement::Other);
        // A child whose port another process holds commits under another
        // port: its transaction is another process's (the table is
        // replaced), the one on its pid's port counted as its own.
        own(4_000_006, true);
        assert_eq!(attribute_in(false, false, 4_000_106, 7), Attribution::Other);
        assert_eq!(attribute_in(false, false, 4_000_006, 8), Attribution::Pending);
        assert_eq!(retire_in(false, 4_000_006, true), Retirement::Exact);
        forget_forking();
    }

    /// Night decision 12 (owner, 2026-10-24): a `firewall.nft_path` script
    /// that runs `nft` as its child commits under the grandchild's pid.
    /// Until one is found nothing changes (another process's at once);
    /// the first such run is recognised at its retirement; afterwards the
    /// one transaction during a run is counted for it. A direct `nft` is
    /// never counted for: another process's transaction is so at once.
    #[test]
    fn a_script_running_nft_as_its_child_is_recognised() {
        let _serial = serial();
        // The first run: another's at once, then recognised.
        own(4_000_011, true);
        assert_eq!(attribute_in(true, false, 77, 4_000_911), Attribution::Other);
        assert_eq!(retire_in(true, 4_000_011, true), Retirement::Forked);
        // Once recognised: counted, its own.
        own(4_000_012, true);
        assert_eq!(attribute_in(true, true, 77, 4_000_912), Attribution::Pending);
        assert_eq!(retire_in(true, 4_000_012, true), Retirement::Forked);
        // The script's and another process's: another's among them.
        own(4_000_013, true);
        attribute_in(true, true, 77, 4_000_913);
        attribute_in(true, true, 78, 4_000_999);
        assert_eq!(retire_in(true, 4_000_013, true), Retirement::Other);
        // A failed script: uncertain (replaced again).
        own(4_000_014, true);
        attribute_in(true, true, 77, 4_000_914);
        assert_eq!(retire_in(true, 4_000_014, false), Retirement::Uncertain);
        // Another pid namespace: recognised after three such runs in a row,
        // then counted; a run on its own port is a direct nft again.
        forget_forking();
        for (n, expected) in [(0, Retirement::Own), (1, Retirement::Own), (2, Retirement::Forked)] {
            own(4_000_040 + n, true);
            assert_eq!(attribute_in(false, false, 77, 4_000_940 + n), Attribution::Other);
            assert_eq!(retire_in(false, 4_000_040 + n, true), expected, "run {n}");
        }
        own(4_000_043, true);
        assert_eq!(attribute_in(false, true, 77, 4_000_943), Attribution::Pending);
        assert_eq!(retire_in(false, 4_000_043, true), Retirement::Forked);
        own(4_000_044, true);
        assert_eq!(attribute_in(false, true, 4_000_044, 7), Attribution::Pending);
        assert_eq!(retire_in(false, 4_000_044, true), Retirement::Exact);
        // A run that breaks the streak starts it again.
        forget_forking();
        for n in 0..2 {
            own(4_000_050 + n, true);
            attribute_in(false, false, 77, 4_000_950 + n);
            retire_in(false, 4_000_050 + n, true);
        }
        own(4_000_052, true);
        attribute_in(false, false, 4_000_052, 7);
        assert_eq!(retire_in(false, 4_000_052, true), Retirement::Exact);
        own(4_000_053, true);
        attribute_in(false, false, 77, 4_000_953);
        assert_eq!(
            retire_in(false, 4_000_053, true),
            Retirement::Own,
            "the streak restarted"
        );
        forget_forking();
        // A direct nft: another process's transaction is so at once,
        // before and after its own, and does not make it a script.
        own(4_000_016, true);
        assert_eq!(attribute_in(true, false, 78, 4_000_999), Attribution::Other);
        assert_eq!(attribute_in(true, false, 79, 4_000_016), Attribution::Own);
        assert_eq!(attribute_in(true, false, 78, 4_000_999), Attribution::Other);
        assert_eq!(retire_in(true, 4_000_016, true), Retirement::Exact);
        // A failed direct nft after another's transaction: nothing hidden.
        own(4_000_017, true);
        assert_eq!(attribute_in(true, false, 78, 4_000_999), Attribution::Other);
        assert_eq!(retire_in(true, 4_000_017, false), Retirement::Own);
        // A listing child is never the fallback's; two writers neither.
        own(4_000_018, false);
        assert_eq!(attribute_in(true, true, 78, 4_000_999), Attribution::Other);
        assert_eq!(retire_in(true, 4_000_018, true), Retirement::Own);
        own(4_000_019, true);
        own(4_000_020, true);
        assert_eq!(attribute_in(true, true, 78, 4_000_999), Attribution::Other);
        assert_eq!(retire_in(true, 4_000_019, true), Retirement::Own);
        assert_eq!(retire_in(true, 4_000_020, true), Retirement::Own);
        // The mode follows the retirements.
        forget_forking();
        own(4_000_021, true);
        attribute_in(true, false, 77, 4_000_921);
        assert_eq!(retire_learning(true, 4_000_021, true), Retirement::Forked);
        assert!(FORKING.load(std::sync::atomic::Ordering::SeqCst));
        own(4_000_022, true);
        attribute_in(true, true, 79, 4_000_022);
        assert_eq!(retire_learning(true, 4_000_022, true), Retirement::Exact);
        assert!(!FORKING.load(std::sync::atomic::Ordering::SeqCst));
        forget_forking();
    }

    /// Mythos L8: other software's names reach nft's command line only as
    /// bare identifiers.
    #[test]
    fn only_bare_names_reach_the_command_line() {
        for ok in ["filter", "t_1", "my-set", "a.b/c", "_x", ".hidden"] {
            assert!(bare_name(ok), "{ok}");
        }
        for bad in [
            "",
            "t s; flush ruleset; list set ip t",
            "a\"b",
            "1st",
            "a b",
            "a;b",
            "a\nb",
            "-o",
        ] {
            assert!(!bare_name(bad), "{bad:?}");
        }
        assert!(bare_family("inet") && !bare_family("ip; flush ruleset"));
    }

    /// Mythos L16: a run whose script leaves a process in its group ends
    /// it, killed while the script was exited and not reaped yet (the
    /// group's number still reserved), then only probed.
    #[tokio::test]
    async fn a_run_ends_what_its_script_left_in_the_group() {
        // A private directory of its own, created here or the test fails:
        // an existing one could be another account's (Codex).
        let dir = std::env::temp_dir().join(format!(
            "polywan-nftctl-left-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&dir)
            .unwrap();
        let script = dir.join("nft");
        let pidfile = dir.join("left.pid");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nsleep 30 >/dev/null 2>&1 &\necho $! > {}\nexit 0\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let started = std::time::Instant::now();
        let r = run_trusted(&script, &["list", "ruleset"], None, Duration::from_secs(5)).await;
        assert!(r.is_ok(), "{r:?}");
        assert!(started.elapsed() < REAP, "{:?}", started.elapsed());
        let left: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        let gone = |p: i32| {
            std::fs::read_to_string(format!("/proc/{p}/stat")).map_or(true, |s| {
                s.rsplit(')').next().is_some_and(|t| t.trim_start().starts_with('Z'))
            })
        };
        let until = std::time::Instant::now() + REAP;
        while !gone(left) && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(gone(left), "the script's background process was not ended");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Codex PK11B-T55: a run that outlives its deadline gives its error at
    /// the deadline; the ending of its process group runs apart.
    #[tokio::test]
    async fn a_run_past_its_deadline_answers_at_the_deadline() {
        // Past the trust check, which needs root-owned directories: the
        // deadline holds for any user running the tests.
        let dir = std::env::temp_dir().join(format!("polywan-nftctl-deadline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("nft");
        std::fs::write(&script, "#!/bin/sh\nsleep 30 &\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let started = std::time::Instant::now();
        let r = run_trusted(&script, &["list", "ruleset"], None, Duration::from_millis(200)).await;
        let elapsed = started.elapsed();
        assert!(r.as_ref().is_err_and(|e| e.contains("did not finish")), "{r:?}");
        assert!(elapsed < Duration::from_millis(400), "{elapsed:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// CG-R14: while something of a child can still commit, its retirement
    /// stays in transit (no application starts); it is sent once nothing
    /// is left.
    #[test]
    fn a_child_that_cannot_be_ended_holds_the_applications() {
        let _serial = serial();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let left = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(3));
            let l = std::sync::Arc::clone(&left);
            IN_TRANSIT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Past its deadline: overdue for the heartbeat until it is gone
            // (IMPL-12).
            let tracked = Tracked::new(4_000_031, std::time::Instant::now() - Duration::from_millis(1));
            hold_retirement(
                Some(tx),
                4_000_031,
                false,
                move || l.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) <= 1,
                Some(tracked),
            );
            assert!(retiring());
            assert!(overdue());
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            assert!(rx.try_recv().is_err() && retiring(), "still held");
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(rx.try_recv().ok(), Some((4_000_031, false)));
            assert!(!overdue(), "no longer once gone");
        });
        assert_eq!(retire_in(true, 4_000_031, false), Retirement::Own);
        assert!(!retiring());
    }

    #[test]
    fn assignments_are_recognised_by_their_mark_not_by_a_name() {
        // As nftables 1.1 lists an assignment and a NAT rule (S2).
        let listing: Value = serde_json::from_str(
            r#"{"nftables":[{"rule":{"chain":"mark","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"original"}},{"mangle":{"key":{"ct":{"key":"mark"}},"value":{"|":[{"&":[{"ct":{"key":"mark"}},4278321151]},65536]}}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"&":[{"meta":{"key":"mark"}},4278321151]},65536]}}},{"return":null}]}},{"rule":{"chain":"nat","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["dnat","lan"]}}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lan2"}},{"masquerade":null}]}}]}"#,
        )
        .unwrap();
        assert!(assigns(&listing, "ipv4", "wana", 0x10000));
        assert!(!assigns(&listing, "ipv4", "wana", 0x20000), "another uplink's value");
        assert!(!assigns(&listing, "ipv6", "wana", 0x10000), "another family");
        assert!(!assigns(&listing, "ipv4", "lan2", 0x20000), "named only by a NAT rule");
    }

    /// FR-REC-6, design D10: counters never make a listing differ; the
    /// runtime sets' elements leave the structure.
    #[test]
    fn normalisation_zeroes_counters_and_splits_runtime_elements() {
        let listing = |packets: u64, elem: &str| -> Value {
            serde_json::from_str(&format!(
                r#"{{"nftables":[{{"counter":{{"family":"inet","name":"ks_post_1_ipv4","table":"polywan","handle":3,"packets":{packets},"bytes":{}}}}},{{"set":{{"family":"inet","name":"uplinks","table":"polywan","type":"ifname","handle":4,"elem":["wana"]}}}},{{"set":{{"family":"inet","name":"portal_1","table":"polywan","type":"nf_proto","flags":["timeout"],"handle":5{elem}}}}},{{"rule":{{"chain":"c","handle":9,"expr":[{{"counter":{{"packets":{packets},"bytes":7}}}},{{"return":null}}]}}}}]}}"#,
                packets * 60
            ))
            .unwrap()
        };
        let a = split(normalize(listing(0, "")));
        let b = split(normalize(listing(
            42,
            r#","elem":[{"elem":{"val":"ipv4","timeout":120,"expires":95}}]"#,
        )));
        assert_eq!(a.structure, b.structure);
        assert_eq!(a.elements["portal_1"], Vec::<Value>::new());
        assert_eq!(b.elements["portal_1"].len(), 1);
        // A structural set keeps its elements: a rename replaces the table.
        assert!(a.structure.to_string().contains(r#""elem":["wana"]"#));
    }

    /// FR-KS-9: what the ruleset wrote into a record set, and its count
    /// (nft 1.1), leave the structure and are no runtime elements.
    #[test]
    fn record_sets_leave_their_elements_out() {
        let listing = |extra: &str| -> Value {
            serde_json::from_str(&format!(
                r#"{{"nftables":[{{"set":{{"family":"inet","name":"rejected_output_v4","table":"polywan","type":["ifname","ipv4_addr","inet_proto","inet_service","mark"],"handle":6,"size":4096,"flags":["timeout","dynamic"],"timeout":600{extra},"stmt":[{{"counter":null}}]}}}}]}}"#
            ))
            .unwrap()
        };
        let empty = split(normalize(listing("")));
        let full = split(normalize(listing(
            r#","count":1,"elem":[{"elem":{"val":{"concat":["wana","192.0.2.1","udp",1194,0]},"expires":599,"counter":{"packets":3,"bytes":90}}}]"#,
        )));
        assert_eq!(empty, full);
        assert!(full.elements.is_empty());
    }

    /// A removal's read-back (FR-OFL-9): PolyWAN's flowtable is told by
    /// its name; inert chains and sets left behind do not count.
    #[test]
    fn the_read_back_tells_the_flowtable() {
        let listing = |extra: &str| {
            split(normalize(
                serde_json::from_str(&format!(
                    r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7"}}}},{{"table":{{"family":"inet","name":"polywan","handle":1}}}},{{"chain":{{"family":"inet","table":"polywan","name":"ofl_a_0","handle":4}}}}{extra}]}}"#
                ))
                .unwrap(),
            ))
        };
        assert!(!listing("").holds_flowtable());
        let held = listing(
            r#",{"flowtable":{"family":"inet","name":"ofl_ft","table":"polywan","handle":7,"hook":"ingress","prio":2147483647,"dev":["lan","wana"]}}"#,
        );
        assert!(held.holds_flowtable());
        for other in [
            r#",{"flowtable":{"family":"inet","name":"other","table":"polywan","handle":7}}"#,
            r#",{"flowtable":{"family":"inet","name":"ofl_ft","table":"fw4","handle":7}}"#,
            r#",{"flowtable":{"family":"ip","name":"ofl_ft","table":"polywan","handle":7}}"#,
        ] {
            assert!(!listing(other).holds_flowtable(), "{other}");
        }
    }

    fn table_with(sets: Vec<nft::Set>) -> nft::Table {
        nft::Table {
            mask: crate::model::FwMask::DEFAULT,
            counters: Vec::new(),
            sets,
            flowtable: None,
            chains: Vec::new(),
        }
    }

    fn set(name: &str, kind: nft::SetKind, elements: Vec<nft::Element>) -> nft::Set {
        nft::Set {
            name: name.into(),
            kind,
            comment: String::new(),
            elements,
        }
    }

    fn listed(json: &str) -> BTreeMap<String, Vec<Value>> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn element_drift_compares_with_the_desired_elements() {
        let window = |family, deadline_ms| nft::Element::Window {
            family,
            timeout_ms: 120_000,
            deadline_ms,
        };
        let t = table_with(vec![
            set(
                "transport_00ffffff",
                nft::SetKind::Mark,
                vec![nft::Element::Mark(0xca6c)],
            ),
            set(
                "local_1_v4",
                nft::SetKind::Addresses(Family::V4),
                vec![
                    nft::Element::Net("192.168.1.0/25".parse().unwrap()),
                    nft::Element::Net("192.168.1.128/25".parse().unwrap()),
                    nft::Element::Net("10.0.0.1/32".parse().unwrap()),
                ],
            ),
            set(
                "portal_1",
                nft::SetKind::Window,
                vec![window(Family::V4, 5000), window(Family::V6, 5000)],
            ),
            set("portal_2", nft::SetKind::Window, Vec::new()),
        ]);
        let ok = r#"{"transport_00ffffff":[51820],
            "local_1_v4":[{"prefix":{"addr":"192.168.1.0","len":24}},"10.0.0.1"],
            "portal_1":[{"elem":{"val":"ipv4","timeout":120,"expires":3}},{"elem":{"val":"ipv6","timeout":120,"expires":3}}],
            "portal_2":[]}"#;
        assert_eq!(element_drift(&t, &listed(ok), 1000), Vec::<String>::new());
        // Merged or split, a range is the same interval.
        let ranges = ok.replace(
            r#"{"prefix":{"addr":"192.168.1.0","len":24}}"#,
            r#"{"range":["192.168.1.0","192.168.1.255"]}"#,
        );
        assert!(element_drift(&t, &listed(&ranges), 1000).is_empty());
        // Past the deadline, the kernel may have removed the elements.
        let expired = ok.replace(
            r#"{"elem":{"val":"ipv4","timeout":120,"expires":3}},{"elem":{"val":"ipv6","timeout":120,"expires":3}}"#,
            "",
        );
        assert_eq!(element_drift(&t, &listed(&expired), 1000), ["portal_1"]);
        assert!(element_drift(&t, &listed(&expired), 5000).is_empty());
        // A third party opening a window, a missing transport, a foreign
        // local network: drift.
        let opened = ok.replace(
            r#""portal_2":[]"#,
            r#""portal_2":[{"elem":{"val":"ipv4","timeout":60}}]"#,
        );
        assert_eq!(element_drift(&t, &listed(&opened), 1000), ["portal_2"]);
        // A window replaced by a permanent element or a longer one (PK6-R1).
        let permanent = ok.replace(r#"{"elem":{"val":"ipv4","timeout":120,"expires":3}}"#, r#""ipv4""#);
        assert_eq!(element_drift(&t, &listed(&permanent), 1000), ["portal_1"]);
        let longer = ok.replace(
            r#""timeout":120,"expires":3}},{"elem":{"val":"ipv6""#,
            r#""timeout":600,"expires":3}},{"elem":{"val":"ipv6""#,
        );
        assert_eq!(element_drift(&t, &listed(&longer), 1000), ["portal_1"]);
        assert_eq!(
            element_drift(&t, &listed(&permanent), 6000),
            ["portal_1"],
            "also past the deadline"
        );
        let missing = ok.replace("[51820]", "[]");
        assert_eq!(element_drift(&t, &listed(&missing), 1000), ["transport_00ffffff"]);
        let wider = ok.replace(r#""addr":"192.168.1.0","len":24"#, r#""addr":"192.168.0.0","len":23"#);
        assert_eq!(element_drift(&t, &listed(&wider), 1000), ["local_1_v4"]);
        // A set the listing lacks entirely holds no element.
        assert_eq!(
            element_drift(&t, &listed(r#"{"local_1_v4":[]}"#), 1000),
            ["transport_00ffffff", "local_1_v4", "portal_1"]
        );
    }

    #[test]
    fn normalisation_removes_handles_and_metainfo() {
        let a: Value = serde_json::from_str(
            r#"{"nftables":[{"metainfo":{"version":"1.1.3"}},{"table":{"family":"inet","name":"t","handle":7}},{"rule":{"chain":"c","handle":3,"expr":[{"return":null}]}}]}"#,
        )
        .unwrap();
        let b: Value = serde_json::from_str(
            r#"{"nftables":[{"metainfo":{"version":"1.0.6","json_schema_version":1}},{"table":{"family":"inet","name":"t","handle":9}},{"rule":{"chain":"c","handle":4,"expr":[{"return":null}]}}]}"#,
        )
        .unwrap();
        assert_eq!(normalize(a), normalize(b));
    }

    /// FR-DISC-1's takeover on Linux 6.1 and 6.12: the flowtable's list
    /// shows the current names of the devices it hooked that still exist;
    /// that, and only that, is the kernel's own doing (Codex PK12T-C3, C4,
    /// Fable PK12T-F6). Reads of the names that disagree (a rename during
    /// the listing) never reach the criterion (`bracketed_names`), and an
    /// agreeing pair around a rename away and back gives a listing the
    /// criterion refuses: judged as a third party's change, conservatively.
    #[test]
    fn a_flowtable_following_its_devices_is_the_kernels_doing() {
        let table = |dev: &str, prio: i64| -> Value {
            serde_json::from_str(&format!(
                r#"{{"nftables":[{{"table":{{"family":"inet","name":"polywan"}}}},{{"flowtable":{{"family":"inet","name":"ofl_ft","table":"polywan","hook":"ingress","prio":{prio},"dev":{dev}}}}}]}}"#
            ))
            .unwrap()
        };
        let recorded = table(r#"["lan","wana"]"#, 2147483647);
        let incarnations: BTreeMap<String, u32> = [("lan".to_owned(), 2), ("wana".to_owned(), 5)].into();
        let names = |pairs: &[(u32, &str)]| -> BTreeMap<u32, String> {
            pairs.iter().map(|(i, n)| (*i, (*n).to_owned())).collect()
        };
        let renamed = names(&[(2, "lan"), (5, "wanq"), (9, "wana")]);
        let followed = |listed: &str, n: &BTreeMap<u32, String>| {
            devices_followed(&table(listed, 2147483647), &recorded, &incarnations, n)
        };
        // Renamed away (another device took the name), in either order.
        assert!(followed(r#"["lan","wanq"]"#, &renamed));
        assert!(followed(r#"["wanq","lan"]"#, &renamed));
        // Deleted: a single device left is a string.
        assert!(followed(r#""lan""#, &names(&[(2, "lan"), (9, "wana")])));
        // A device more, a device fewer, another name: a third party's.
        assert!(!followed(r#"["lan","wanq","eth7"]"#, &renamed));
        assert!(!followed(r#""lan""#, &renamed));
        assert!(
            !followed(r#"["lan","wana"]"#, &renamed),
            "the new device hooked by someone else"
        );
        // A rename away and back inside the listing: the names agree, the
        // listing does not match them.
        assert!(!followed(r#"["lan","wanq"]"#, &names(&[(2, "lan"), (5, "wana")])));
        // Anything else differing is judged as before.
        let other = table(r#"["lan","wanq"]"#, 0);
        assert!(!devices_followed(&other, &recorded, &incarnations, &renamed));
        // No flowtable of PolyWAN's in the listing.
        let none: Value =
            serde_json::from_str(r#"{"nftables":[{"table":{"family":"inet","name":"polywan"}}]}"#).unwrap();
        assert!(!devices_followed(&none, &recorded, &incarnations, &renamed));
    }

    #[test]
    fn flowtable_devices_in_both_json_forms() {
        let r: Value = serde_json::from_str(
            r#"{"nftables":[{"flowtable":{"family":"inet","table":"f","name":"ft","dev":"wan0"}},{"flowtable":{"family":"inet","table":"f","name":"ft2","dev":["lan","wan1"]}}]}"#,
        )
        .unwrap();
        let d = flowtable_devices(&r);
        assert_eq!(
            d.iter().map(|(_, x)| x.as_str()).collect::<Vec<_>>(),
            ["wan0", "lan", "wan1"]
        );
        assert_eq!(d[0].0, "inet f ft");
    }

    /// FR-REC-8's inventory of the kill switch's dispatch: a base chain of
    /// the expected hook at the filter priority, its jump, a stage with
    /// rules; any of them missing or different is not a dispatch.
    #[test]
    fn the_inventory_sees_each_stages_dispatch() {
        let listing = |hook: &str, prio: i64, jump: bool, stage_rules: usize| {
            let mut v = vec![
                serde_json::json!({"chain": {"name": "ks_final", "hook": hook, "prio": prio}}),
                serde_json::json!({"chain": {"name": "ks_post"}}),
            ];
            if jump {
                v.push(serde_json::json!({"rule": {"chain": "ks_final", "expr": [{"jump": {"target": "ks_post"}}]}}));
            }
            for _ in 0..stage_rules {
                v.push(serde_json::json!({"rule": {"chain": "ks_post", "expr": [{"drop": null}]}}));
            }
            Inventory::of(&serde_json::json!({ "nftables": v }))
        };
        assert!(listing("postrouting", 0, true, 2).dispatches("postrouting", "ks_final", "ks_post"));
        assert!(!listing("postrouting", -10, true, 2).dispatches("postrouting", "ks_final", "ks_post"));
        assert!(!listing("forward", 0, true, 2).dispatches("postrouting", "ks_final", "ks_post"));
        assert!(!listing("postrouting", 0, false, 2).dispatches("postrouting", "ks_final", "ks_post"));
        assert!(!listing("postrouting", 0, true, 0).dispatches("postrouting", "ks_final", "ks_post"));
    }
}
