//! The lease service (PK8-D16): the one actor on the driving host that
//! owns a machine's power for a case.
//!
//! The driver (a case) starts it as a transient unit, `systemd-run --unit
//! polywan-vmlevel-lease-<run>` running `polywan-testbed vm lease`, so that
//! it outlives the driver. The service opens a pidfd on the driver, takes
//! the level's lock (the configuration's `lock`), restores a machine a dead
//! service left behind, admits the target ([`Machine::admit`]), starts the
//! netconsole collector, restores and starts the machine and copies the
//! testbed binary into it, then reports `ready` in its state file. From
//! then on it watches: the driver's release request, the driver's end
//! (exit, crash or SIGKILL: the pidfd becomes readable), a heartbeat older
//! than the bound, the lease's time limit, or a signal to the service. Any
//! of them ends the lease: the guest's journal is collected within a bound,
//! the machine is powered off and restored to its clean snapshot (unless
//! `POLYWAN_VM_KEEP=1` in the driver's environment), and the state file
//! says `released` with the reason.
//!
//! Files: the lease's state directory (`STATE_DIR/<run>`: `state.json`,
//! `heartbeat`, `release`, `suspended-boot`) and the case's results
//! (`lease.log`, `lease.json`, `netconsole.log`, `journal-*.log`, the
//! console log `console.log` where the backend keeps one,
//! `ops.jsonl`). `STATE_DIR/current.json` names the machine a service holds,
//! so that the next service can recover it if this one is killed.

use std::fs;
use std::io::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use serde::{Deserialize, Serialize};

use super::{Config, Heartbeat, Machine};
use crate::netns::checked;
use crate::topology::{trusted_record, write_new};

/// The netconsole log's bound.
const NETCONSOLE_LIMIT: u64 = 16 << 20;

/// A lease's state, as its service reports it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum State {
    Starting,
    /// The machine runs in this boot.
    Ready {
        boot_id: String,
    },
    /// No machine for the case; the service is cleaning up.
    Failed {
        error: String,
    },
    /// The service is done: the machine is off.
    Released(Released),
}

/// How a lease ended.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Released {
    pub reason: String,
    /// The guest's journal was collected.
    pub collected: bool,
    /// The machine is back on its clean snapshot.
    pub restored: bool,
    pub errors: Vec<String>,
}

/// The arguments of `polywan-testbed vm lease`.
#[derive(Clone, Debug, clap::Args)]
pub struct ServeArgs {
    #[arg(long)]
    pub config: PathBuf,
    #[arg(long)]
    pub target: String,
    #[arg(long)]
    pub run: String,
    #[arg(long)]
    pub case: String,
    #[arg(long)]
    pub results: PathBuf,
    #[arg(long)]
    pub driver_pid: u32,
    /// The driver's start time (`/proc/PID/stat` field 22), against a
    /// recycled process identifier.
    #[arg(long)]
    pub driver_start: u64,
    /// Stop the machine without restoring its disk.
    #[arg(long)]
    pub keep: bool,
    /// The testbed binary copied into the guest: the static build for the
    /// target's architecture (the service's own executable by default).
    #[arg(long)]
    pub guest_bin: Option<PathBuf>,
}

/// What `current.json` records.
#[derive(Debug, Serialize, Deserialize)]
struct Current {
    run: String,
    target: String,
    results: PathBuf,
    /// The service's control group (cgroup v2 path), where whatever it
    /// launched stays until its unit has killed it.
    #[serde(default)]
    cgroup: Option<String>,
}

/// This process's control group in the unified hierarchy.
fn own_cgroup() -> Option<String> {
    fs::read_to_string("/proc/self/cgroup")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
}

/// Waits until control group `cgroup` (a cgroup v2 path) is gone or
/// empty, until `end`; an error if it is not, or cannot be read.
fn wait_emptied(cgroup: &str, end: Instant) -> Result<()> {
    let procs = Path::new("/sys/fs/cgroup")
        .join(cgroup.trim_start_matches('/'))
        .join("cgroup.procs");
    loop {
        let left = match fs::read_to_string(&procs) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            r => r.with_context(|| format!("reading {}", procs.display()))?,
        };
        if left.trim().is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < end,
            "processes still in {}: {}",
            procs.display(),
            left.split_whitespace().collect::<Vec<_>>().join(", ")
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Replaces a file atomically.
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_extension("tmp");
    write_new(&tmp, text, 0o600)?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

fn write_state(dir: &Path, s: &State) -> Result<()> {
    write_atomic(&dir.join("state.json"), &serde_json::to_string(s)?)
}

pub fn read_state(dir: &Path) -> Option<State> {
    serde_json::from_str(&fs::read_to_string(dir.join("state.json")).ok()?).ok()
}

/// A process's start time, `/proc/PID/stat` field 22.
fn start_time(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The command name may hold spaces and parentheses: fields after the last ')'.
    let rest = stat.rsplit_once(')').context("/proc stat")?.1;
    rest.split_whitespace()
        .nth(19)
        .context("start time")?
        .parse()
        .context("start time")
}

/// The lease's log: `lease.log` in the results and the service's journal.
struct Log(Option<fs::File>);

impl Log {
    fn say(&mut self, msg: &str) {
        let t = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or_default();
        eprintln!("{msg}");
        if let Some(f) = &mut self.0 {
            let _ = writeln!(f, "{t:.3} {msg}");
        }
    }
}

/// `polywan-testbed vm lease`: the service.
pub fn serve(a: ServeArgs) -> Result<()> {
    let cfg = Config::load(&a.config)?;
    let dir = cfg.driver.lease_dir(&a.run);
    let mut log = Log(fs::File::options()
        .create(true)
        .append(true)
        .open(a.results.join("lease.log"))
        .ok());
    // Signals to the service end the lease like a release; blocked before
    // any thread starts, so that only the signalfd sees them.
    let mut mask = SigSet::empty();
    for s in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        mask.add(s);
    }
    mask.thread_block()?;
    let signals = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)?;
    // No machine for the case: the failure, then the final state.
    let fail = |log: &mut Log, error: String, errors: Vec<String>| -> Result<()> {
        log.say(&error);
        write_state(&dir, &State::Failed { error: error.clone() })?;
        finish(
            &dir,
            &a.results,
            log,
            Released {
                reason: error,
                errors,
                ..Released::default()
            },
        )
    };
    let driver = i32::try_from(a.driver_pid)
        .ok()
        .and_then(Pid::from_raw)
        .context("the driver's process identifier")?;
    let pidfd = match pidfd_open(driver, PidfdFlags::empty()) {
        Ok(fd) if start_time(a.driver_pid).ok() == Some(a.driver_start) => fd,
        _ => {
            return fail(
                &mut log,
                format!("the driver {} ended before its lease started", a.driver_pid),
                vec![],
            );
        }
    };
    let lock = match take_lock(&cfg, &pidfd) {
        Ok(l) => l,
        Err(e) => return fail(&mut log, format!("{e:#}"), vec![]),
    };
    log.say(&format!("run {} holds the lock for {} ({})", a.run, a.target, a.case));
    let started = Instant::now();
    // A machine a lost lease may have left running blocks admission.
    if let Err(e) = recover(&cfg, &mut log) {
        return fail(
            &mut log,
            format!("not admitted: recovering a lost lease's machine: {e:#}"),
            vec![],
        );
    }
    // Its waits end with the driver: a driver gone during acquisition
    // does not keep the machine booting.
    let beat = match pidfd.try_clone() {
        Ok(fd) => Heartbeat::new(None).watching(fd),
        Err(e) => return fail(&mut log, format!("the driver's pidfd: {e}"), vec![]),
    };
    let mut machine = match Machine::new(&cfg, &a.target, &a.run, &dir, &a.results, beat) {
        Ok(m) => m,
        Err(e) => return fail(&mut log, format!("{e:#}"), vec![]),
    };
    if let Err(e) = machine.admit(&cfg) {
        return fail(&mut log, format!("not admitted: {e:#}"), vec![]);
    }
    let bin = match a.guest_bin.clone().map_or_else(std::env::current_exe, Ok) {
        Ok(b) => b,
        Err(e) => return fail(&mut log, format!("the service's own executable: {e}"), vec![]),
    };
    let current = cfg.driver.state_dir.join("current.json");
    write_atomic(
        &current,
        &serde_json::to_string(&Current {
            run: a.run.clone(),
            target: a.target.clone(),
            results: a.results.clone(),
            cgroup: own_cgroup(),
        })?,
    )?;
    let stop = Arc::new(AtomicBool::new(false));
    let collector = match cfg.driver.netconsole {
        Some(addr) => match netconsole(addr, &a.results.join("netconsole.log"), stop.clone()) {
            Ok(h) => Some(h),
            Err(e) => {
                // Best effort (PK8-D14): the case goes on without it.
                log.say(&format!("no netconsole collector on {addr}: {e:#}"));
                None
            }
        },
        None => None,
    };
    // From here on every path ends the lease: the machine may run.
    let reason = match machine.acquire(&bin) {
        Ok(()) => {
            let boot_id = machine.boot_id().unwrap_or_default().to_owned();
            log.say(&format!(
                "{} is up in boot {boot_id} after {:.1} s",
                a.target,
                started.elapsed().as_secs_f64()
            ));
            match write_state(&dir, &State::Ready { boot_id }) {
                Ok(()) => watch(&cfg, &dir, &pidfd, &signals, started),
                Err(e) => format!("reporting ready failed: {e:#}"),
            }
        }
        Err(e) => {
            let error = format!("acquiring {}: {e:#}", a.target);
            log.say(&error);
            let _ = write_state(&dir, &State::Failed { error });
            "acquisition failed".to_owned()
        }
    };
    log.say(&format!("ending the lease: {reason}"));
    let (released, stopped) = end_lease(&mut machine, &cfg, &mut log, reason, a.keep);
    // `current.json` stays while the machine may still run: the next
    // service recovers it.
    if stopped {
        let _ = fs::remove_file(&current);
    }
    stop.store(true, Ordering::Relaxed);
    if let Some(h) = collector {
        let _ = h.join();
    }
    drop(lock);
    finish(&dir, &a.results, &mut log, released)
}

/// Ends a lease: the guest's journal collected within the bound, the
/// machine powered off and, unless `keep`, restored; whether it is off.
fn end_lease(m: &mut Machine, cfg: &Config, log: &mut Log, reason: String, keep: bool) -> (Released, bool) {
    let mut r = Released {
        reason,
        ..Released::default()
    };
    // Diagnostics are wanted most when the driver died.
    m.detach_driver();
    r.collected = collect(m, cfg, log, &mut r.errors);
    // A transient API failure must not leave the machine running.
    let mut stopped = false;
    for attempt in 1..=3 {
        match m.power_off() {
            Ok(()) => {
                stopped = true;
                break;
            }
            Err(e) if attempt == 3 => r.errors.push(format!("stopping the machine: {e:#}")),
            Err(e) => {
                log.say(&format!("stopping the machine (attempt {attempt}): {e:#}"));
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
    if let Some(log) = m.backend().console_log().filter(|l| stopped && l.exists())
        && let Err(e) = fs::copy(&log, m.results().join("console.log"))
    {
        r.errors.push(format!("keeping the console log {}: {e}", log.display()));
    }
    if stopped && keep {
        log.say("machine stopped, disk kept (POLYWAN_VM_KEEP=1)");
    } else if stopped {
        match m.backend().rollback() {
            Ok(()) => r.restored = true,
            Err(e) => r.errors.push(format!("restoring the clean snapshot: {e:#}")),
        }
    }
    (r, stopped)
}

/// The final state, in the lease directory and as the results'
/// `lease.json`.
fn finish(dir: &Path, results: &Path, log: &mut Log, r: Released) -> Result<()> {
    for e in &r.errors {
        log.say(e);
    }
    let failed = !r.errors.is_empty();
    let state = State::Released(r);
    let _ = fs::write(results.join("lease.json"), serde_json::to_string_pretty(&state)?);
    write_state(dir, &state)?;
    log.say("lease released");
    ensure!(!failed, "the lease ended with errors");
    Ok(())
}

/// Takes the level's lock, waiting for it up to the configured bound while
/// the driver lives.
fn take_lock(cfg: &Config, driver: &impl std::os::fd::AsFd) -> Result<fs::File> {
    let f = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&cfg.driver.lock)
        .with_context(|| format!("opening the lock {}", cfg.driver.lock.display()))?;
    let end = Instant::now() + Duration::from_secs(cfg.driver.lock_wait_s);
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(fs::TryLockError::WouldBlock) => {}
            Err(fs::TryLockError::Error(e)) => return Err(e).context("taking the lock"),
        }
        ensure!(
            Instant::now() < end,
            "the vm level's lock {} is held after {} s: another machine runs",
            cfg.driver.lock.display(),
            cfg.driver.lock_wait_s
        );
        let mut fds = [PollFd::new(driver, PollFlags::IN)];
        poll(&mut fds, Some(&Timespec { tv_sec: 1, tv_nsec: 0 }))?;
        ensure!(
            fds[0].revents().is_empty(),
            "the driver ended while its lease waited for the lock"
        );
    }
}

/// Collects, stops and restores the machine of a service that died
/// holding it, and gives that lease its final state.
fn recover(cfg: &Config, log: &mut Log) -> Result<()> {
    let path = cfg.driver.state_dir.join("current.json");
    // Acted on as root: only a record only root could write.
    if !trusted_record(&path)? {
        return Ok(());
    }
    let c: Current = serde_json::from_str(&fs::read_to_string(&path)?).context("current.json")?;
    log.say(&format!(
        "run {} lost its lease service: collecting, stopping and restoring {}",
        c.run, c.target
    ));
    // The lost service's unit kills what the service left as it stops (a
    // QEMU child that never wrote its pid file included): its control
    // group must be empty first (a unit can fail with survivors).
    let cgroup = c
        .cgroup
        .clone()
        .unwrap_or_else(|| format!("/system.slice/{}.service", lease_unit(&c.run)));
    wait_emptied(
        &cgroup,
        Instant::now() + Duration::from_secs(cfg.driver.collect_s + 150),
    )
    .context("the lost lease's processes")?;
    let old = cfg.driver.lease_dir(&c.run);
    let mut m = Machine::new(cfg, &c.target, &c.run, &old, &c.results, Heartbeat::new(None))?;
    let (r, stopped) = end_lease(&mut m, cfg, log, "recovered by the next lease".into(), false);
    // A journal the hung guest could not give is logged, not fatal: only
    // a machine left running or dirty blocks the next case.
    let (restored, errors) = (r.restored, r.errors.join("; "));
    for e in &r.errors {
        log.say(&format!("recovering {}: {e}", c.target));
    }
    let _ = fs::create_dir_all(&old);
    let _ = finish(&old, &c.results, &mut Log(None), r);
    ensure!(stopped && restored, "{errors}");
    fs::remove_file(&path)?;
    Ok(())
}

/// The guest's journal within the bound, if the machine runs.
fn collect(m: &Machine, cfg: &Config, log: &mut Log, errors: &mut Vec<String>) -> bool {
    match m.backend().running() {
        Ok(true) => {}
        Ok(false) => {
            log.say("the machine is off: nothing to collect from the guest");
            return false;
        }
        Err(e) => {
            errors.push(format!("reading the machine's state: {e:#}"));
            return false;
        }
    }
    match m.journal("release", Duration::from_secs(cfg.driver.collect_s)) {
        Ok(p) => {
            log.say(&format!("journal collected: {}", p.display()));
            true
        }
        Err(e) => {
            errors.push(format!(
                "collecting the journal (only the host-side results are kept): {e:#}"
            ));
            false
        }
    }
}

/// Waits for the end of the lease; its reason.
fn watch(cfg: &Config, dir: &Path, pidfd: &impl std::os::fd::AsFd, signals: &SignalFd, started: Instant) -> String {
    let heartbeat = dir.join("heartbeat");
    let bound = Duration::from_secs(cfg.driver.heartbeat_s);
    loop {
        let mut fds = [PollFd::new(pidfd, PollFlags::IN), PollFd::new(signals, PollFlags::IN)];
        if let Err(e) = poll(&mut fds, Some(&Timespec { tv_sec: 1, tv_nsec: 0 })) {
            return format!("waiting failed: {e}");
        }
        if !fds[0].revents().is_empty() {
            return "the driver ended".into();
        }
        if !fds[1].revents().is_empty() {
            let sig = signals.read_signal().ok().flatten().map_or(0, |s| s.ssi_signo);
            return format!("signal {sig} to the lease service");
        }
        if dir.join("release").exists() {
            return "released by the driver".into();
        }
        // A heartbeat in the future (the clock stepped back) is fresh.
        let age = fs::metadata(&heartbeat)
            .and_then(|m| m.modified())
            .ok()
            .map(|t| SystemTime::now().duration_since(t).unwrap_or_default());
        match age {
            Some(a) if a > bound => return format!("no heartbeat from the driver for {} s", a.as_secs()),
            None => return "the driver's heartbeat file is gone".into(),
            _ => {}
        }
        if started.elapsed() > Duration::from_secs(cfg.driver.max_lease_s) {
            return format!("the lease's time limit ({} s)", cfg.driver.max_lease_s);
        }
    }
}

/// Receives netconsole's UDP datagrams into `out`, up to the bound.
fn netconsole(addr: SocketAddr, out: &Path, stop: Arc<AtomicBool>) -> Result<std::thread::JoinHandle<()>> {
    let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    let sock: UdpSocket = s.into();
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut f = fs::File::options().create(true).append(true).open(out)?;
    Ok(std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut written = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let Ok((n, _)) = sock.recv_from(&mut buf) else { continue };
            if written + n as u64 > NETCONSOLE_LIMIT {
                continue;
            }
            written += n as u64;
            let _ = f.write_all(&buf[..n]);
        }
    }))
}

/// A machine acquired for a case: the driver's side of the lease.
pub struct Lease {
    machine: Machine,
    dir: PathBuf,
    unit: String,
    wait: Duration,
    done: bool,
}

impl Lease {
    /// Acquires `target` for `case` through a lease service running `bin`
    /// (the static testbed binary), which copies `guest_bin` into the guest
    /// (`bin` itself on an x86_64 target, the armv7 build on armv7), with
    /// the configuration at `config`. Results go to
    /// `RESULTS/<revision>/<target>/<case>/<run>/`, the revision being
    /// `POLYWAN_VM_REVISION` (default `dev`).
    pub fn acquire(config: &Path, target: &str, case: &str, bin: &Path, guest_bin: &Path) -> Result<Lease> {
        // The service runs from `/`: absolute paths only.
        let config = &fs::canonicalize(config).with_context(|| format!("{}", config.display()))?;
        let bin = &fs::canonicalize(bin).with_context(|| format!("{}", bin.display()))?;
        let guest_bin = &fs::canonicalize(guest_bin).with_context(|| format!("{}", guest_bin.display()))?;
        let cfg = Config::load(config)?;
        cfg.target(target)?;
        let run = crate::topology::random_run_id();
        let results = cfg.driver.results_dir(target, case, &run)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cfg.driver.state_dir)?;
        let meta = fs::symlink_metadata(&cfg.driver.state_dir)?;
        ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "{} is not a root-owned directory only root can write",
            cfg.driver.state_dir.display()
        );
        let dir = cfg.driver.lease_dir(&run);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::create_dir_all(&results)?;
        fs::write(dir.join("heartbeat"), b"")?;
        write_state(&dir, &State::Starting)?;
        let me = std::process::id();
        let unit = lease_unit(&run);
        let keep = std::env::var_os("POLYWAN_VM_KEEP").is_some_and(|v| v == "1");
        let mut c = Command::new("systemd-run");
        c.arg(format!("--unit={unit}"))
            .args(["--collect", "--quiet"])
            // Whatever the service leaves when it ends (killed included),
            // its unit kills: a QEMU child among them.
            .arg("--property=KillMode=control-group")
            .arg(format!("--property=TimeoutStopSec={}", cfg.driver.collect_s + 120))
            .arg("--")
            .arg(bin)
            .args(["vm", "lease", "--config"])
            .arg(config)
            .args(["--target", target, "--run", &run, "--case", case, "--results"])
            .arg(&results)
            .args([
                "--driver-pid",
                &me.to_string(),
                "--driver-start",
                &start_time(me)?.to_string(),
            ]);
        if keep {
            c.arg("--keep");
        }
        if guest_bin != bin {
            c.arg("--guest-bin").arg(guest_bin);
        }
        checked(c).context("starting the lease service")?;
        let beat = Heartbeat::new(Some(dir.join("heartbeat")));
        let machine = Machine::new(&cfg, target, &run, &dir, &results, beat)?;
        let wait = machine.scaled(Duration::from_secs(cfg.driver.collect_s + 300));
        let mut lease = Lease {
            machine,
            dir,
            unit,
            wait,
            done: false,
        };
        // The lock, then the acquisition (a boot at the machine's pace).
        let bound = Duration::from_secs(cfg.driver.lock_wait_s) + lease.machine.scaled(Duration::from_secs(600));
        match lease.wait_for(bound, |s| !matches!(s, State::Starting))? {
            State::Ready { boot_id } => {
                lease.machine.set_boot(boot_id);
                Ok(lease)
            }
            State::Failed { error } => {
                let released = lease.wait_released();
                lease.done = true;
                let more = match released {
                    Ok(r) if !r.errors.is_empty() => format!(" (and: {})", r.errors.join("; ")),
                    Err(e) => format!(" (and: {e:#})"),
                    _ => String::new(),
                };
                bail!(
                    "{target}: {error}{more}; results in {}",
                    lease.machine.results().display()
                )
            }
            other => {
                lease.done = true;
                bail!("{target}: the lease service reported {other:?} before the machine was ready")
            }
        }
    }

    /// Waits until the state satisfies `done`, beating; an error if the
    /// service ends first or the bound passes.
    fn wait_for(&self, bound: Duration, done: impl Fn(&State) -> bool) -> Result<State> {
        let end = Instant::now() + bound;
        loop {
            if let Some(s) = read_state(&self.dir)
                && done(&s)
            {
                return Ok(s);
            }
            if !unit_active(&self.unit) {
                // The last state may have been written just before the end.
                if let Some(s) = read_state(&self.dir)
                    && done(&s)
                {
                    return Ok(s);
                }
                bail!(
                    "the lease service {} ended without reporting (journalctl -u {})",
                    self.unit,
                    self.unit
                );
            }
            ensure!(
                Instant::now() < end,
                "the lease service {} did not report within {} s",
                self.unit,
                bound.as_secs()
            );
            self.machine.heartbeat().sleep(Duration::from_millis(500));
        }
    }

    fn wait_released(&self) -> Result<Released> {
        match self.wait_for(self.wait, |s| matches!(s, State::Released(_)))? {
            State::Released(r) => Ok(r),
            _ => unreachable!("waited for a release"),
        }
    }

    /// Releases the machine: its service collects, powers it off and
    /// restores it; returns once it did.
    pub fn release(mut self) -> Result<Released> {
        self.done = true;
        self.end()
    }

    fn end(&mut self) -> Result<Released> {
        self.machine.close();
        fs::write(self.dir.join("release"), b"")?;
        let r = self.wait_released()?;
        let _ = fs::remove_dir_all(&self.dir);
        Ok(r)
    }
}

/// The transient unit of run `run`'s lease service.
fn lease_unit(run: &str) -> String {
    format!("polywan-vmlevel-lease-{run}")
}

fn unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

impl Deref for Lease {
    type Target = Machine;
    fn deref(&self) -> &Machine {
        &self.machine
    }
}

impl DerefMut for Lease {
    fn deref_mut(&mut self) -> &mut Machine {
        &mut self.machine
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.done {
            self.done = true;
            match self.end() {
                Ok(r) if !r.errors.is_empty() => {
                    eprintln!("polywan-testbed: lease {}: {}", self.unit, r.errors.join("; "))
                }
                Err(e) => eprintln!("polywan-testbed: releasing {}: {e:#}", self.unit),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_lease_is_recovered_only_once_its_cgroup_is_empty() {
        assert!(wait_emptied("/polywan-testbed-no-such-cgroup", Instant::now()).is_ok());
        // This test's own control group holds this process.
        let own = own_cgroup().expect("a cgroup v2 path");
        let e = wait_emptied(&own, Instant::now()).unwrap_err().to_string();
        assert!(e.contains("processes still in"), "{e}");
    }

    #[test]
    fn states_round_trip() {
        for s in [
            State::Starting,
            State::Ready { boot_id: "b".into() },
            State::Failed { error: "e".into() },
            State::Released(Released {
                reason: "r".into(),
                collected: true,
                restored: false,
                errors: vec!["x".into()],
            }),
        ] {
            let text = serde_json::to_string(&s).unwrap();
            assert_eq!(serde_json::from_str::<State>(&text).unwrap(), s, "{text}");
        }
        assert_eq!(
            serde_json::to_string(&State::Ready { boot_id: "b".into() }).unwrap(),
            r#"{"state":"ready","boot_id":"b"}"#
        );
    }

    #[test]
    fn start_time_is_this_process() {
        let me = std::process::id();
        assert_eq!(start_time(me).unwrap(), start_time(me).unwrap());
        let cfg = crate::machine::Config::parse(include_str!("../../../../tests/vm/machines.example.toml")).unwrap();
        assert!(cfg.driver.results_dir("t", "vm_power_loss_and_reboot", "r").is_ok());
        assert!(cfg.driver.results_dir("t", "../x", "r").is_err());
    }
}
