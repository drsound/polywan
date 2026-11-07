//! Package 13 acceptance scenarios (SPEC.md §14.3): the watchdog's
//! heartbeat at the namespace level (AS-86's keep-alive cases, design note
//! 13 D2 to D6), with the daemon under test (`POLYWAN_DAEMON_BIN`) in the
//! router namespace, started directly with a recording notification socket
//! in place of systemd's: every datagram the daemon sends is timed, so that
//! the keep-alives' gaps, their absence before `READY=1` and after
//! `STOPPING=1`, and the stalls of each task are measured exactly. The
//! real watchdog (SIGABRT, the restart, the core dump) runs under the
//! packaged unit (`unit.rs`).
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::plan::{Family, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan};

#[macro_use]
mod common;
use common::*;

/// The datagrams the daemon sent to its notification socket, timed.
#[derive(Clone)]
struct Recorder {
    path: PathBuf,
    seen: Arc<Mutex<Vec<(Instant, String)>>>,
}

impl Recorder {
    fn new(dir: &Path) -> Result<Recorder> {
        let path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&path);
        let socket = UnixDatagram::bind(&path).context("the recording socket")?;
        let seen: Arc<Mutex<Vec<(Instant, String)>>> = Arc::default();
        let into = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = socket.recv(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let now = Instant::now();
                let mut seen = into.lock().unwrap();
                for line in text.lines() {
                    seen.push((now, line.to_owned()));
                }
            }
        });
        Ok(Recorder { path, seen })
    }

    /// The times of the lines equal to `line`.
    fn times(&self, line: &str) -> Vec<Instant> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, l)| l == line)
            .map(|(t, _)| *t)
            .collect()
    }

    fn keepalives(&self) -> Vec<Instant> {
        self.times("WATCHDOG=1")
    }

    /// The keep-alives between `from` and `to`.
    fn keepalives_between(&self, from: Instant, to: Instant) -> Vec<Instant> {
        self.keepalives()
            .into_iter()
            .filter(|t| *t >= from && *t <= to)
            .collect()
    }

    /// The longest gap between keep-alives from `from` to `to`, the ends
    /// included.
    fn longest_gap(&self, from: Instant, to: Instant) -> Duration {
        let mut points = vec![from];
        points.extend(self.keepalives_between(from, to));
        points.push(to);
        points.windows(2).map(|w| w[1] - w[0]).max().unwrap_or_default()
    }
}

/// A daemon started directly (also when the suite runs under the unit)
/// with the recording socket as `NOTIFY_SOCKET`, `WATCHDOG_USEC` when
/// given, and the stall control file.
fn heartbeat_daemon(
    t: &testbed::Topology,
    config: &str,
    watchdog_usec: Option<u64>,
) -> Result<(Polywan, Recorder, Stall)> {
    let mut f = t.prepare_polywan(config)?;
    f.direct();
    let recorder = Recorder::new(&t.exec_dir()?)?;
    let stall = Stall::new(&mut f)?;
    f.set_env("NOTIFY_SOCKET", &recorder.path.display().to_string());
    if let Some(us) = watchdog_usec {
        f.set_env("WATCHDOG_USEC", &us.to_string());
    }
    Ok((f, recorder, stall))
}

/// The interval of the epochs in these cases: `WATCHDOG_USEC` 3 s.
const EVERY: Duration = Duration::from_secs(1);
const USEC: u64 = 3_000_000;
/// What an epoch may add to the interval on a loaded test machine.
const SLACK: Duration = Duration::from_millis(1500);

/// Waits until the daemon has sent `READY=1` and a first keep-alive.
fn wait_running(t: &testbed::Topology, f: &Polywan, r: &Recorder) -> Result<()> {
    f.wait_installed(t)?;
    t.wait_for("READY=1 and a keep-alive", Duration::from_secs(10), || {
        Ok(!r.times("READY=1").is_empty() && !r.keepalives().is_empty())
    })
    .with_context(|| f.log())?;
    Ok(())
}

/// AS-86 (IMPL-12), namespace level: keep-alives every epoch once
/// `READY=1` was sent, none before it; each of the State, the Observer,
/// the Reconciler and the Probers stalled in turn stops them, and they
/// resume once it goes on; none after `STOPPING=1`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as86_each_stalled_task_stops_the_keepalives() -> Result<()> {
    let t = build();
    let config = polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", "");
    let (mut f, r, stall) = heartbeat_daemon(&t, &config, Some(USEC))?;
    f.start(&t)?;
    wait_running(&t, &f, &r)?;
    let ready = r.times("READY=1")[0];
    assert!(
        r.keepalives().iter().all(|k| *k > ready),
        "no keep-alive before READY=1"
    );
    let watched = Instant::now();
    std::thread::sleep(Duration::from_secs(4));
    let gap = r.longest_gap(watched, Instant::now());
    assert!(gap <= EVERY + SLACK, "keep-alives every epoch: longest gap {gap:?}");
    for (n, task) in ["state", "observer", "reconciler", "prober"].into_iter().enumerate() {
        stall.set(task)?;
        f.wait_log(&t, "stalled by the test hook", n + 1, Duration::from_secs(5))
            .with_context(|| task.to_owned())?;
        // An epoch that the task answered before stalling may still end.
        let stalled = Instant::now() + EVERY + SLACK;
        std::thread::sleep(Duration::from_secs(4));
        let during = r.keepalives_between(stalled, Instant::now());
        assert!(during.is_empty(), "{task} stalled: {} keep-alives", during.len());
        stall.clear()?;
        let resumed = Instant::now();
        t.wait_for("the keep-alives again", Duration::from_secs(5), || {
            Ok(!r.keepalives_between(resumed, Instant::now()).is_empty())
        })
        .with_context(|| format!("{task} resumed: {}", f.log()))?;
    }
    f.stop()?;
    let stopping = *r.times("STOPPING=1").first().context("STOPPING=1")?;
    assert!(
        r.keepalives().iter().all(|k| *k < stopping),
        "no keep-alive after STOPPING=1"
    );
    Ok(())
}

/// AS-86 (IMPL-12, Codex PK13-D4): the Reconciler keeps acknowledging while
/// an operation waits for the kernel within its 5 s deadline, and stops
/// once that wait is overdue, until the operation ends.
#[test]
#[ignore = "needs root and network namespaces"]
fn as86_an_overdue_reconciler_wait_stops_the_keepalives() -> Result<()> {
    let t = build();
    let config = polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", "");
    let (mut f, r, stall) = heartbeat_daemon(&t, &config, Some(USEC))?;
    f.start(&t)?;
    wait_running(&t, &f, &r)?;
    stall.set("reconciler-op")?;
    std::thread::sleep(Duration::from_millis(200));
    // A drain needs route changes: the Reconciler's next operation.
    let began = Instant::now();
    let socket = f.control_socket().display().to_string();
    let drain = f.cli_child(&["drain", "a", "--socket", &socket])?;
    f.wait_log(&t, "stalled by the test hook", 1, Duration::from_secs(5))?;
    std::thread::sleep(Duration::from_secs(9));
    let kept = r.longest_gap(began, began + Duration::from_secs(4));
    assert!(kept <= EVERY + SLACK, "within the deadline: longest gap {kept:?}");
    let overdue = r.keepalives_between(began + Duration::from_secs(5) + EVERY + SLACK, Instant::now());
    assert!(overdue.is_empty(), "past the deadline: {} keep-alives", overdue.len());
    stall.clear()?;
    let resumed = Instant::now();
    t.wait_for("the keep-alives again", Duration::from_secs(5), || {
        Ok(!r.keepalives_between(resumed, Instant::now()).is_empty())
    })?;
    drain.wait_with_output()?;
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    Ok(())
}

/// AS-86 (IMPL-12): legitimate waits never stop the keep-alives: an `nft`
/// transaction lasting 9 s (the deadline is 10 s), a probe attempt waiting
/// for its deadline on a slow line, Probers created and removed during
/// epochs by a flapping carrier, and an uplink added and removed by
/// reloads.
#[test]
#[ignore = "needs root and network namespaces"]
fn as86_legitimate_waits_keep_the_keepalives() -> Result<()> {
    let t = build();
    let (mut f, r, _stall) = heartbeat_daemon(&t, "", Some(USEC))?;
    let slow = f.dir.join("nft-slow");
    let (wrapper, flag) = nft_wrapper(&t, &f, &["-f"], &format!("touch {}; sleep 9", slow.display()))?;
    let more = format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display());
    let health = HealthSpec::fast();
    let two = polywan::config(&ab(), &[Family::V4], &health, "", &more);
    f.write_config(&two)?;
    f.start(&t)?;
    wait_running(&t, &f, &r)?;
    // A 9 s transaction: a reload that adds C changes the table.
    let three = polywan::config(&abc(), &[Family::V4], &health, "", &more);
    std::fs::write(&flag, "")?;
    let began = Instant::now();
    // Its answer may come before the application ends (FR-API-3).
    let _ = f.reload_with(&three);
    t.wait_for("the slow transaction", Duration::from_secs(5), || Ok(slow.exists()))?;
    std::fs::remove_file(&flag)?;
    std::thread::sleep((began + Duration::from_secs(11)).saturating_duration_since(Instant::now()));
    let gap = r.longest_gap(began, Instant::now());
    assert!(gap <= EVERY + SLACK, "9 s transaction: longest gap {gap:?}");
    f.wait_installed(&t)?;
    polywan::succeeded(f.reload_with(&two)?)?;
    // A slow line: B's attempts wait for their deadline.
    t.netem(Uplink::B, "delay 900ms")?;
    let began = Instant::now();
    std::thread::sleep(Duration::from_secs(4));
    let gap = r.longest_gap(began, Instant::now());
    assert!(gap <= EVERY + SLACK, "slow attempts: longest gap {gap:?}");
    t.clear_netem(Uplink::B)?;
    // Probers removed and created while B's carrier flaps.
    let began = Instant::now();
    for _ in 0..10 {
        t.carrier_down(Uplink::B)?;
        std::thread::sleep(Duration::from_millis(200));
        t.carrier_up(Uplink::B)?;
        std::thread::sleep(Duration::from_millis(200));
    }
    let gap = r.longest_gap(began, Instant::now());
    assert!(gap <= EVERY + SLACK, "flapping carrier: longest gap {gap:?}");
    // An uplink added and removed: its Probers join and leave.
    let began = Instant::now();
    polywan::succeeded(f.reload_with(&three)?)?;
    std::thread::sleep(Duration::from_secs(2));
    polywan::succeeded(f.reload_with(&two)?)?;
    std::thread::sleep(Duration::from_secs(2));
    let gap = r.longest_gap(began, Instant::now());
    assert!(gap <= EVERY + SLACK, "reloads: longest gap {gap:?}");
    Ok(())
}

/// AS-86 (IMPL-12): no keep-alive without `WATCHDOG_USEC`, nor when
/// `WATCHDOG_PID` names another process; `READY=1` is sent either way.
#[test]
#[ignore = "needs root and network namespaces"]
fn as86_no_keepalives_without_the_watchdog_or_for_another_process() -> Result<()> {
    let t = build();
    let config = polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", "");
    let (mut f, r, _stall) = heartbeat_daemon(&t, &config, None)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wait_for("READY=1", Duration::from_secs(10), || {
        Ok(!r.times("READY=1").is_empty())
    })?;
    std::thread::sleep(Duration::from_secs(3));
    assert!(r.keepalives().is_empty(), "without WATCHDOG_USEC");
    f.stop()?;
    f.set_env("WATCHDOG_USEC", &USEC.to_string());
    f.set_env("WATCHDOG_PID", "1");
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wait_for("READY=1 again", Duration::from_secs(10), || {
        Ok(r.times("READY=1").len() == 2)
    })?;
    std::thread::sleep(Duration::from_secs(3));
    assert!(r.keepalives().is_empty(), "WATCHDOG_PID of another process");
    Ok(())
}
