//! Hooks for the acceptance scenarios. They act only in builds with the
//! `test-hooks` feature, which `tests/vm/run-suite.sh` enables and release
//! builds never do; otherwise they do nothing.

use std::time::Duration;

use crate::model::Family;

/// `POLYWAN_TEST_BOOTTIME_SHIFT_MS`: milliseconds added to `CLOCK_BOOTTIME`, so
/// that a scenario can age the health checkpoint past its maximum age on a
/// host that booted less than that age ago (AS-47).
#[cfg(feature = "test-hooks")]
pub fn boottime_shift_ms() -> u64 {
    static SHIFT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SHIFT.get_or_init(|| {
        std::env::var("POLYWAN_TEST_BOOTTIME_SHIFT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    })
}

/// `POLYWAN_TEST_SUSPEND_FILE`: a file holding milliseconds that the daemon
/// takes as time spent suspended, added to `CLOCK_BOOTTIME` and to the
/// suspend offset (FR-PROBE-4), so that a namespace scenario injects a
/// resume. One value every consumer reads (the State's check,
/// `state::boottime_ms`, the probers' rounds), read outside the State by a
/// thread of its own every 50 ms; it never
/// decreases.
#[cfg(feature = "test-hooks")]
pub fn suspended_ms() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static VALUE: AtomicU64 = AtomicU64::new(0);
    static WATCH: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    WATCH.get_or_init(|| {
        let Some(path) = std::env::var_os("POLYWAN_TEST_SUSPEND_FILE") else {
            return;
        };
        let read = move || {
            if let Some(v) = std::fs::read_to_string(&path).ok().and_then(|t| t.trim().parse().ok()) {
                VALUE.fetch_max(v, Ordering::SeqCst);
            }
        };
        read();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(50));
                read();
            }
        });
    });
    VALUE.load(Ordering::SeqCst)
}

/// `POLYWAN_TEST_TAILSCALE_SOCKET`: tailscaled's socket instead of
/// `default`, so that scenarios running side by side each ask their own
/// tailscaled.
#[cfg(feature = "test-hooks")]
pub fn tailscale_socket(default: &str) -> std::path::PathBuf {
    std::env::var_os("POLYWAN_TEST_TAILSCALE_SOCKET").map_or_else(|| default.into(), Into::into)
}

/// `POLYWAN_TEST_PIN_DIR`: the group pins' directory instead of `default`,
/// so that scenarios running side by side keep their pins apart.
/// Read once; the availability child gets it through [`pin_dir_env`].
#[cfg(feature = "test-hooks")]
pub fn pin_dir(default: &'static str) -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| std::env::var_os("POLYWAN_TEST_PIN_DIR").map_or_else(|| default.into(), Into::into))
}

/// The environment that passes [`pin_dir`]'s directory to a child.
#[cfg(feature = "test-hooks")]
pub fn pin_dir_env() -> Vec<(String, String)> {
    std::env::var_os("POLYWAN_TEST_PIN_DIR")
        .map(|d| ("POLYWAN_TEST_PIN_DIR".to_owned(), d.to_string_lossy().into_owned()))
        .into_iter()
        .collect()
}

/// `POLYWAN_TEST_MANAGERS`: a control file holding the managers' view as
/// JSON, which the managers' reader reads instead of the system bus: namespace
/// scenarios run no bus.
#[cfg(feature = "test-hooks")]
pub fn managers_file() -> Option<std::path::PathBuf> {
    std::env::var_os("POLYWAN_TEST_MANAGERS").map(Into::into)
}

/// `POLYWAN_TEST_GATEWAY_WARNING_MS`: the delay of the FR-SYS-3 warning about a
/// missing IPv6 gateway, in milliseconds, instead of `default`, so that a
/// scenario need not wait for it.
/// `POLYWAN_TEST_RA_RETRY_MS`: how long the Router Advertisement
/// listener waits before trying again, in milliseconds, instead of
/// `default` (AS-92's `ra_observation_unavailable`).
#[cfg(feature = "test-hooks")]
pub fn ra_retry(default: Duration) -> Duration {
    std::env::var("POLYWAN_TEST_RA_RETRY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(default, Duration::from_millis)
}

/// `POLYWAN_TEST_RA_FAIL_FILE`: while this file exists, the Router
/// Advertisement listener's socket cannot be opened (AS-92).
#[cfg(feature = "test-hooks")]
pub fn ra_socket() -> std::io::Result<()> {
    match std::env::var_os("POLYWAN_TEST_RA_FAIL_FILE") {
        Some(f) if std::path::Path::new(&f).exists() => Err(std::io::Error::other("refused by the test hook")),
        _ => Ok(()),
    }
}

/// `POLYWAN_TEST_OSRELEASE`: the kernel release the daemon and
/// `check-config` read instead of `/proc/sys/kernel/osrelease`
/// (AS-92's `platform_unsupported`).
#[cfg(feature = "test-hooks")]
pub fn osrelease() -> String {
    std::env::var("POLYWAN_TEST_OSRELEASE")
        .unwrap_or_else(|_| std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default())
}

#[cfg(feature = "test-hooks")]
pub fn gateway_warning(default: Duration) -> Duration {
    static DELAY: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    let delay = *DELAY.get_or_init(|| {
        std::env::var("POLYWAN_TEST_GATEWAY_WARNING_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(Duration::from_millis)
    });
    delay.unwrap_or(default)
}

/// `POLYWAN_TEST_GROUPS_CHECK_MS`: the bound of startup's and a reload's
/// checks of the `unit` groups against the system manager, in
/// milliseconds, instead of `default`, so that a scenario can make the
/// manager answer too late.
#[cfg(feature = "test-hooks")]
pub fn groups_check(default: Duration) -> Duration {
    std::env::var("POLYWAN_TEST_GROUPS_CHECK_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(default, Duration::from_millis)
}

/// `POLYWAN_TEST_UNMATCHED_WITHIN_MS`: how long after a launch's
/// acknowledgement an unproven scope judged then is still reported
/// unmatched, in milliseconds, instead of `default` (a minute,
/// `follow::REPORTED_WITHIN`), so that AS-91 need not wait a minute;
/// following's unit tests cover the minute.
#[cfg(feature = "test-hooks")]
pub fn unmatched_within(default: Duration) -> Duration {
    std::env::var("POLYWAN_TEST_UNMATCHED_WITHIN_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(default, Duration::from_millis)
}

/// `POLYWAN_TEST_HOLD_REPEAT_MS`: how long a path that returned through
/// the roaming hold must be `up` before a loss of carrier is held again,
/// in milliseconds, instead of `default` (a minute, `hold::REPEAT_MS`), so
/// that AS-81 need not wait minutes; `hold`'s unit tests cover the minute.
#[cfg(feature = "test-hooks")]
pub fn hold_repeat_ms(default: u64) -> u64 {
    static REPEAT: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    let repeat = *REPEAT.get_or_init(|| {
        std::env::var("POLYWAN_TEST_HOLD_REPEAT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
    });
    repeat.unwrap_or(default)
}

/// `POLYWAN_TEST_EVIDENCE_SIZE`: the evidence sets' size instead of
/// `default`, so that AS-72 fills one with a few connections: a set filled by
/// another program is lost at the retirement its
/// change causes.
#[cfg(feature = "test-hooks")]
pub fn evidence_size(default: u32) -> u32 {
    static SIZE: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    let size = *SIZE.get_or_init(|| {
        std::env::var("POLYWAN_TEST_EVIDENCE_SIZE")
            .ok()
            .and_then(|v| v.parse().ok())
    });
    size.unwrap_or(default)
}

/// `POLYWAN_TEST_RECEIVE_BUFFER`: the routing subscription's receive
/// buffer in bytes instead of `default`, so that a burst of another
/// program's routes overruns it and AS-74 sees lost notifications.
#[cfg(feature = "test-hooks")]
pub fn receive_buffer(default: usize) -> usize {
    std::env::var("POLYWAN_TEST_RECEIVE_BUFFER")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// `POLYWAN_TEST_SLOW_WRITES`: a control file holding milliseconds; while it
/// exists, every job of the persistence lane first waits that long, as a
/// slow storage device would (IMPL-4 scenarios). Waiting creates
/// `<file>.waiting`, so that a scenario knows the lane is held.
#[cfg(feature = "test-hooks")]
pub fn slow_persistence() {
    let Some(path) = std::env::var_os("POLYWAN_TEST_SLOW_WRITES") else {
        return;
    };
    if let Some(ms) = std::fs::read_to_string(&path).ok().and_then(|t| t.trim().parse().ok()) {
        let mut waiting = path;
        waiting.push(".waiting");
        let _ = std::fs::write(waiting, "");
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// `POLYWAN_TEST_HOLD_NFT`: a control file holding part of the name of an
/// nftables lane's step ([`step`]'s names); while it exists and holds such
/// a part, the application of that step waits before it begins, in flight
/// as a slow one would be (AS-73: an event during an application, an
/// application waiting when a retirement completes). Each wait appends the
/// step's name to `<file>.held`, so that a scenario knows the lane is held.
#[cfg(feature = "test-hooks")]
pub async fn hold_nft(step: &str) {
    use std::io::Write;

    let Some(path) = std::env::var_os("POLYWAN_TEST_HOLD_NFT").map(std::path::PathBuf::from) else {
        return;
    };
    let holds = || {
        std::fs::read_to_string(&path).is_ok_and(|t| {
            let t = t.trim();
            !t.is_empty() && step.contains(t)
        })
    };
    if !holds() {
        return;
    }
    let mut held = path.clone().into_os_string();
    held.push(".held");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(held) {
        let _ = writeln!(f, "{step}");
    }
    while holds() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `POLYWAN_TEST_GENERATOR_CONFIG`: the configuration the generator reads
/// instead of the default path (AS-89's namespace cases).
#[cfg(feature = "test-hooks")]
pub fn generator_config() -> Option<std::path::PathBuf> {
    std::env::var_os("POLYWAN_TEST_GENERATOR_CONFIG").map(Into::into)
}

/// `POLYWAN_TEST_NO_MANAGER_RELOAD`: the groups task never asks the
/// system manager to reload (the namespace scenarios share the host's).
#[cfg(feature = "test-hooks")]
pub fn no_manager_reload() -> bool {
    std::env::var_os("POLYWAN_TEST_NO_MANAGER_RELOAD").is_some()
}

/// `POLYWAN_TEST_MAIL_TIMES`: `MINUTE_MS,DEADLINE_MS`, the length of the
/// minute of email retries and of the rolling hour, and the sendmail
/// deadline, so that a scenario can cross them (AS-07, AS-25).
#[cfg(feature = "test-hooks")]
pub fn mail_times(default: crate::mail::Times) -> crate::mail::Times {
    let Ok(v) = std::env::var("POLYWAN_TEST_MAIL_TIMES") else {
        return default;
    };
    let mut ms = v.split(',').map(|n| n.trim().parse().ok().map(Duration::from_millis));
    match (ms.next().flatten(), ms.next().flatten()) {
        (Some(minute), Some(deadline)) => crate::mail::Times { minute, deadline },
        _ => default,
    }
}

/// `POLYWAN_TEST_STALL_FILE`: a control file naming, one per line, the
/// tasks that stall (AS-86): `state`, `observer`,
/// `reconciler`, `prober` (every Prober), `reconciler-op` (the Reconciler's
/// next kernel wait never ends while it keeps taking tokens), `stop` (the
/// stop, once `STOPPING=1` is sent). Read by a
/// thread of its own every 50 ms; each task awaits [`stall`] between two
/// operations, so that only the named task stops while the runtime runs.
#[cfg(feature = "test-hooks")]
fn stalled(task: &str) -> bool {
    static NAMES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    static WATCH: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    WATCH.get_or_init(|| {
        let Some(path) = std::env::var_os("POLYWAN_TEST_STALL_FILE") else {
            return;
        };
        let read = move || {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let names: Vec<String> = text
                .lines()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect();
            let mut current = NAMES.lock().unwrap_or_else(|e| e.into_inner());
            if *current != names {
                let line = names.join(" ");
                *current = names;
                drop(current);
                // A scenario waits for it before it goes on.
                tracing::info!("stall file in effect: {line:?}");
            }
        };
        // Read once before the first gate: a stall armed
        // before the start is not missed.
        read();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(50));
                read();
            }
        });
    });
    NAMES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|n| n == task)
}

/// Waits while the control file names `task` ([`stalled`]).
#[cfg(feature = "test-hooks")]
pub async fn stall(task: &str) {
    if stalled(task) {
        tracing::warn!(task, "stalled by the test hook");
        while stalled(task) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// A failure injected before a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injected {
    pub message: String,
    /// Injected by `empty:TEXT`: a failing route replacement also removes
    /// the route it replaces first, the empty-table outcome of an IPv6
    /// multipath replacement that fails after the first insertion
    /// (FR-ROUTE-2, AS-36).
    pub removes_route: bool,
}

impl std::fmt::Display for Injected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Injected {}

/// `POLYWAN_TEST_FAULTS`: a control file for failure injection (AS-27, AS-36).
/// Every step of the reconciler and of cleanup calls this before acting.
/// While the file holds a number N greater than 0, the step proceeds and the
/// file is rewritten with N - 1; while it holds 0, the step fails with an
/// injected error, until the file is removed or rewritten. While it holds
/// `match:TEXT`, the steps whose name contains TEXT fail and the others
/// proceed; `empty:TEXT` is the same, and the failure also removes the
/// route ([`Injected::removes_route`]); `crash:TEXT` aborts the process at
/// such a step. Every step is appended to
/// `<file>.steps`, followed by ` failed` when it failed.
#[cfg(feature = "test-hooks")]
pub fn step(name: impl std::fmt::Display) -> Result<(), Injected> {
    use std::io::Write;

    let Some(path) = std::env::var_os("POLYWAN_TEST_FAULTS").map(std::path::PathBuf::from) else {
        return Ok(());
    };
    let name = name.to_string();
    let control = std::fs::read_to_string(&path).unwrap_or_default();
    let control = control.trim();
    let failure = |removes_route| {
        Err(Injected {
            message: format!("failure injected before {name}"),
            removes_route,
        })
    };
    // `crash:TEXT`: the process aborts at the first step whose name holds
    // TEXT, after recording it (AS-46).
    if let Some(text) = control.strip_prefix("crash:")
        && name.contains(text)
    {
        let mut steps = path.clone().into_os_string();
        steps.push(".steps");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(steps) {
            let _ = writeln!(f, "{name} crashed");
        }
        std::process::abort();
    }
    let selective = control
        .strip_prefix("match:")
        .map(|text| (text, false))
        .or_else(|| control.strip_prefix("empty:").map(|text| (text, true)));
    let result = if let Some((text, removes_route)) = selective {
        if name.contains(text) {
            failure(removes_route)
        } else {
            Ok(())
        }
    } else {
        match control.parse::<u64>().ok() {
            Some(0) => failure(false),
            Some(n) => {
                let _ = std::fs::write(&path, (n - 1).to_string());
                Ok(())
            }
            None => Ok(()),
        }
    };
    let mut steps = path.into_os_string();
    steps.push(".steps");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(steps) {
        let _ = writeln!(f, "{name}{}", if result.is_err() { " failed" } else { "" });
    }
    result
}

/// `after:TEXT` in the failure-injection file: a step whose name holds
/// TEXT runs, and then reports a failure, as an `nft_path` that commits and
/// exits non-zero would; recorded as `NAME failed after`.
/// [`step`] lets such a step proceed.
#[cfg(feature = "test-hooks")]
pub fn after(name: impl std::fmt::Display) -> Result<(), Injected> {
    use std::io::Write;

    let Some(path) = std::env::var_os("POLYWAN_TEST_FAULTS").map(std::path::PathBuf::from) else {
        return Ok(());
    };
    let name = name.to_string();
    let control = std::fs::read_to_string(&path).unwrap_or_default();
    let Some(text) = control.trim().strip_prefix("after:") else {
        return Ok(());
    };
    if !name.contains(text) {
        return Ok(());
    }
    let mut steps = path.into_os_string();
    steps.push(".steps");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(steps) {
        let _ = writeln!(f, "{name} failed after");
    }
    Err(Injected {
        message: format!("failure injected after {name}"),
        removes_route: false,
    })
}

/// The table whose route an `empty:` failure removed: the daemon ignores
/// the deletion's notification, as a kernel failure need not send one, so
/// that only the re-read of the table corrects its view (AS-36).
#[cfg(feature = "test-hooks")]
static HIDDEN: std::sync::Mutex<Option<(Family, u32)>> = std::sync::Mutex::new(None);

/// Records the deletion that the simulated failure performs next.
#[cfg(feature = "test-hooks")]
pub fn hide_deletion(family: Family, table: u32) {
    *HIDDEN.lock().unwrap_or_else(|e| e.into_inner()) = Some((family, table));
}

/// Whether a deletion notification is the hidden one; it is consumed.
#[cfg(feature = "test-hooks")]
pub fn hidden_deletion(family: Family, table: u32) -> bool {
    let mut hidden = HIDDEN.lock().unwrap_or_else(|e| e.into_inner());
    if *hidden == Some((family, table)) {
        *hidden = None;
        return true;
    }
    false
}

/// `POLYWAN_TEST_SINGLE_PHASE`: `1` applies every retirement
/// (`Change::Retire`) in one transaction, as before FR-OFL-5's amendment, so
/// that the kill-switch and path-withdrawal cases of AS-72 still reach
/// connections accelerated without their
/// offload flag and prove that a retirement returns them to the slow path.
#[cfg(feature = "test-hooks")]
pub fn single_phase() -> bool {
    std::env::var("POLYWAN_TEST_SINGLE_PHASE").is_ok_and(|v| v == "1")
}

#[cfg(not(feature = "test-hooks"))]
pub fn single_phase() -> bool {
    false
}

#[cfg(not(feature = "test-hooks"))]
pub fn slow_persistence() {}

#[cfg(not(feature = "test-hooks"))]
pub async fn hold_nft(_step: &str) {}

#[cfg(not(feature = "test-hooks"))]
pub async fn stall(_task: &str) {}

#[cfg(not(feature = "test-hooks"))]
pub fn mail_times(default: crate::mail::Times) -> crate::mail::Times {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn generator_config() -> Option<std::path::PathBuf> {
    None
}

#[cfg(not(feature = "test-hooks"))]
pub fn no_manager_reload() -> bool {
    false
}

#[cfg(not(feature = "test-hooks"))]
pub fn boottime_shift_ms() -> u64 {
    0
}

#[cfg(not(feature = "test-hooks"))]
pub fn suspended_ms() -> u64 {
    0
}

#[cfg(not(feature = "test-hooks"))]
pub fn managers_file() -> Option<std::path::PathBuf> {
    None
}

#[cfg(not(feature = "test-hooks"))]
pub fn tailscale_socket(default: &str) -> std::path::PathBuf {
    default.into()
}

#[cfg(not(feature = "test-hooks"))]
pub fn pin_dir(default: &'static str) -> &'static std::path::Path {
    std::path::Path::new(default)
}

#[cfg(not(feature = "test-hooks"))]
pub fn pin_dir_env() -> Vec<(String, String)> {
    Vec::new()
}

#[cfg(not(feature = "test-hooks"))]
pub fn gateway_warning(default: Duration) -> Duration {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn ra_retry(default: Duration) -> Duration {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn ra_socket() -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(feature = "test-hooks"))]
pub fn osrelease() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default()
}

#[cfg(not(feature = "test-hooks"))]
pub fn groups_check(default: Duration) -> Duration {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn unmatched_within(default: Duration) -> Duration {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn hold_repeat_ms(default: u64) -> u64 {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn evidence_size(default: u32) -> u32 {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn receive_buffer(default: usize) -> usize {
    default
}

#[cfg(not(feature = "test-hooks"))]
pub fn step(_name: impl std::fmt::Display) -> Result<(), Injected> {
    Ok(())
}

#[cfg(not(feature = "test-hooks"))]
pub fn after(_name: impl std::fmt::Display) -> Result<(), Injected> {
    Ok(())
}

#[cfg(not(feature = "test-hooks"))]
pub fn hide_deletion(_family: Family, _table: u32) {}

#[cfg(not(feature = "test-hooks"))]
pub fn hidden_deletion(_family: Family, _table: u32) -> bool {
    false
}
