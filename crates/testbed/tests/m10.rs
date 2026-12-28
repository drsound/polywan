//! Acceptance scenarios (SPEC.md §14.3): the watchdog's
//! heartbeat at the namespace level (AS-86's keep-alive cases), with the daemon
//! under test (`POLYWAN_DAEMON_BIN`) in the
//! router namespace, started directly with a recording notification socket
//! in place of systemd's: every datagram the daemon sends is timed, so that
//! the keep-alives' gaps, their absence before `READY=1` and after
//! `STOPPING=1`, and the stalls of each task are measured exactly. The
//! real watchdog (SIGABRT, the restart, the core dump) runs under the
//! packaged unit (`unit.rs`).
//!
//! It also holds AS-85's email cases (FR-MAIL-3, FR-MAIL-5): retries until
//! accepted, the one backlog, the outage summary, the email state across
//! a crash, a stop and a restart, and the outages at startup, with a
//! recording sendmail stub (`testbed::sendmail`) and the daemon's test time
//! scale (`POLYWAN_TEST_MAIL_TIMES`: a "minute" of retries is 200 ms, or
//! 1 s where a case needs a long window between two retries).
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ::polywan::doc::Code;
use ::polywan::doc::testing::expect_code;
use anyhow::{Context, Result};
use testbed::Topology;
use testbed::plan::{Family, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, succeeded};
use testbed::sendmail::{Call, Mode, Stub};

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

    /// Returns once everything sent so far is recorded (the recorder reads
    /// on a thread of its own, in the order of sending).
    fn drain(&self, t: &Topology) -> Result<()> {
        const END: &str = "polywan-testbed: end";
        let before = self.times(END).len();
        UnixDatagram::unbound()?.send_to(END.as_bytes(), &self.path)?;
        t.wait_for("the recorder's last line", Duration::from_secs(10), || {
            Ok(self.times(END).len() > before)
        })
        .map(drop)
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
    r.drain(&t)?;
    let stopping = *r.times("STOPPING=1").first().context("STOPPING=1")?;
    assert!(
        r.keepalives().iter().all(|k| *k < stopping),
        "no keep-alive after STOPPING=1"
    );
    Ok(())
}

/// AS-86 (IMPL-12): the Reconciler keeps acknowledging while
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
    stall.set_running(&t, &f, "reconciler-op")?;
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
    // Its answer may come before the application ends (FR-API-3): the
    // raw CLI, whose busy answer is not followed.
    f.write_config(&three)?;
    let _ = f.reload_cli();
    t.wait_for("the slow transaction", Duration::from_secs(5), || Ok(slow.exists()))?;
    std::fs::remove_file(&flag)?;
    std::thread::sleep((began + Duration::from_secs(11)).saturating_duration_since(Instant::now()));
    let gap = r.longest_gap(began, Instant::now());
    assert!(gap <= EVERY + SLACK, "9 s transaction: longest gap {gap:?}");
    f.wait_installed(&t)?;
    f.reload_with(&two)?;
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
    f.reload_with(&three)?;
    std::thread::sleep(Duration::from_secs(2));
    f.reload_with(&two)?;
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

// ---------------------------------------------------------------------
// AS-85: email retries and outages (FR-MAIL-3, FR-MAIL-5)
// ---------------------------------------------------------------------

/// The email coalescing window of these cases.
const COALESCE: Duration = Duration::from_secs(1);

/// Tolerance of a retry's lateness against its scaled point.
const LATE: Duration = Duration::from_millis(1500);

/// A daemon with email through `stub` (`coalesce = "1s"`), the retries'
/// minute `minute_ms` long and the sendmail deadline 2 s, with `email` more
/// keys of `[notify.email]` and `extra` more tables; started, installed,
/// with both uplinks in and every startup email accepted.
fn mail_polywan(t: &Topology, stub: &Stub, minute_ms: u64, email: &str, extra: &str) -> Result<Polywan> {
    let to = ["admin@example.com", "noc@example.org"];
    let config = with(&format!(
        "{}{extra}",
        notify_email(&stub.path, "coalesce = \"1s\"\n", &to, email)
    ));
    let mut f = t.prepare_polywan(&config)?;
    f.set_env("POLYWAN_TEST_MAIL_TIMES", &format!("{minute_ms},2000"));
    f.start(t)?;
    mail_ready(t, &f, stub)?;
    Ok(f)
}

/// The daemon installed, both uplinks in, every event so far mailed.
fn mail_ready(t: &Topology, f: &Polywan, stub: &Stub) -> Result<()> {
    f.wait_installed(t)?;
    wait_members(t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    wait_mailed(t, f, stub, 0, &MAILED)
}

/// A short description of calls, for a failure to explain itself: offset
/// from the first call, mode, Subject, Message-ID and the start of the body.
fn describe(calls: &[Call]) -> String {
    let first = calls.first().map(|c| c.at);
    calls
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let at = first.and_then(|f| c.at.duration_since(f).ok()).unwrap_or_default();
            let body = c.message.as_ref().map_or("", |m| m.body.as_str());
            format!(
                "#{i} +{at:.3?} {} subject={:?} id={:?} body={:?}",
                c.mode,
                c.header("Subject").unwrap_or(""),
                c.header("Message-ID").unwrap_or(""),
                body.chars().take(500).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The lines of the daemon's log about email, outages and problems.
fn excerpt(f: &Polywan) -> String {
    f.log()
        .lines()
        .filter(|l| ["email", "outage", "WARN", "ERROR"].iter().any(|k| l.contains(k)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What a failed case prints: the stub's calls and the log's excerpt.
fn evidence(stub: &Stub, f: &Polywan) -> String {
    format!(
        "stub calls:\n{}\nlog excerpt:\n{}",
        describe(&stub.calls().unwrap_or_default()),
        excerpt(f)
    )
}

/// The times of the log lines containing `needle` (tracing's
/// `2026-11-07T12:34:56.123456Z` stamps, to the millisecond).
fn log_times(log: &str, needle: &str) -> Vec<SystemTime> {
    log.lines()
        .filter(|l| l.contains(needle))
        .filter_map(|l| ::polywan::events::parse_rfc3339(&format!("{}Z", l.trim_start().get(..23)?)))
        .collect()
}

/// When the first submission failed since the daemon's start.
fn first_failure(f: &Polywan) -> Result<SystemTime> {
    log_times(&f.log(), "email submission failed")
        .first()
        .copied()
        .context("no failed submission in the log")
}

/// `later` minus `earlier`, zero when it is before.
fn after(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or_default()
}

fn subject(c: &Call) -> &str {
    c.header("Subject").unwrap_or("")
}

fn body(c: &Call) -> &str {
    c.message.as_ref().map_or("", |m| m.body.as_str())
}

fn accepted(c: &Call) -> bool {
    c.mode == "accept"
}

/// Waits until an accepted call after the first `mark` calls, its message
/// read (the stub writes it aside, then renames it: a slow machine shows
/// the call before its message), satisfies `want`, and returns it.
fn wait_accepted(
    t: &Topology,
    stub: &Stub,
    mark: usize,
    what: &str,
    timeout: Duration,
    want: impl Fn(&Call) -> bool,
) -> Result<Call> {
    let mut found = None;
    t.wait_for(what, timeout, || {
        found = stub
            .calls()?
            .into_iter()
            .skip(mark)
            .find(|c| accepted(c) && c.message.is_some() && want(c));
        Ok(found.is_some())
    })?;
    found.context(what.to_owned())
}

/// The status section `notifications` of `f`.
fn has_finding(s: &serde_json::Value, code: &str) -> bool {
    s["findings"]["entries"]
        .as_array()
        .is_some_and(|a| a.iter().any(|f| f["code"] == code))
}

/// Email failing as the status shows it: `delayed` messages, since when,
/// the last attempt failed, and the finding `email_failing`.
fn failing_shown(s: &serde_json::Value, delayed: u64) -> bool {
    let e = &s["notifications"]["email"];
    e["delayed"] == delayed
        && e["failing_since"].is_string()
        && e["last_attempt_failed"] == true
        && has_finding(s, "email_failing")
}

/// Email not failing as the status shows it.
fn not_failing_shown(s: &serde_json::Value) -> bool {
    let e = &s["notifications"]["email"];
    e["delayed"] == 0
        && e["failing_since"].is_null()
        && e["last_attempt_failed"] == false
        && !has_finding(s, "email_failing")
}

/// Whether the metrics at `addr` (`tcp:HOST:PORT`) have the line.
fn metric(t: &Topology, addr: &str, line: &str) -> Result<bool> {
    let (code, text) = t.http(Path::new(addr), "GET", "/metrics")?;
    anyhow::ensure!(code == 200, "metrics: {code} {text}");
    Ok(text.lines().any(|l| l == line))
}

fn wait_metric(t: &Topology, addr: &str, line: &str, timeout: Duration) -> Result<()> {
    t.wait_for(&format!("metrics line {line:?}"), timeout, || metric(t, addr, line))
        .map(|_| ())
}

/// The first event of `kind` after sequence number `after` whose message
/// contains `needle`.
fn event_of(f: &Polywan, after: u64, kind: &str, needle: &str) -> Result<serde_json::Value> {
    f.events_json(after)?
        .into_iter()
        .find(|e| e["type"] == kind && e["message"].as_str().is_some_and(|m| m.contains(needle)))
        .with_context(|| format!("no {kind} event with {needle:?} after #{after}"))
}

fn event_time(e: &serde_json::Value) -> Result<SystemTime> {
    e["time"]
        .as_str()
        .and_then(::polywan::events::parse_rfc3339)
        .with_context(|| format!("no time in {e}"))
}

/// Every path of every uplink loses its upstream: the outage starts.
/// Returns the cursor from before it.
fn lose_everything(t: &Topology, f: &Polywan) -> Result<u64> {
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    t.upstream_down(Uplink::B)?;
    f.wait_event(cursor, "outage_started", "", 1, Duration::from_secs(20))?;
    Ok(cursor)
}

/// Every upstream is back.
fn restore_everything(t: &Topology) -> Result<()> {
    t.upstream_up(Uplink::A)?;
    t.upstream_up(Uplink::B)
}

/// The start of the outage in progress, as the status shows it.
fn outage_start(f: &Polywan) -> Result<String> {
    f.status()?["notifications"]["outage"]["start"]
        .as_str()
        .map(str::to_owned)
        .context("no outage in the status")
}

/// AS-85, retries until accepted (FR-MAIL-3), with the minute shortened to
/// 200 ms: a submission that hangs to its deadline (2 s) while another
/// message is admitted, then five failures, then acceptance. Every message
/// waiting is one backlog, retried 1, 5, 15, 30 and 45 minutes after the
/// first failure (0.2, 1, 3, 6, 9 s) and then every 15 (3 s), always as
/// `PolyWAN delayed notifications` with both changes, oldest first, under
/// the same Message-ID since the contents did not change, a new one against
/// the hung message's; the status shows the two delayed messages, since
/// when, that the last attempt failed and the finding `email_failing`, and
/// the metrics `polywan_notifications_delayed`; the acceptance ends them all
/// and no retry follows.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_failures_are_retried_until_accepted_as_one_backlog() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let addr = "tcp:127.0.0.1:9760";
    let f = mail_polywan(&t, &stub, 200, "", "[metrics]\nlisten = \"127.0.0.1:9760\"\n")?;
    let before = stub.calls()?.len();
    let mut modes = vec![Mode::Hang];
    modes.extend([Mode::Exit(75); 5]);
    stub.script(&modes)?;
    succeeded(f.drain("a", true, false)?)?;
    // The hung call holds the sendmail turn until its deadline: the
    // undrain's batch closes and waits meanwhile.
    stub.wait_calls(&t, before + 1, Duration::from_secs(10))
        .with_context(|| evidence(&stub, &f))?;
    succeeded(f.drain("a", false, false)?)?;
    let mut shown = serde_json::Value::Null;
    f.wait_status(&t, "email failing in the status", Duration::from_secs(8), |s| {
        let failing = failing_shown(s, 2);
        if failing {
            shown = s.clone();
        }
        failing
    })
    .with_context(|| {
        format!(
            "{}\n{}",
            f.status().map(|s| s["notifications"].to_string()).unwrap_or_default(),
            evidence(&stub, &f)
        )
    })?;
    expect_code(&shown, Code::EmailFailing);
    wait_metric(&t, addr, "polywan_notifications_delayed 2", Duration::from_secs(3))
        .with_context(|| evidence(&stub, &f))?;
    let calls = stub
        .wait_calls(&t, before + 7, Duration::from_secs(40))
        .with_context(|| evidence(&stub, &f))?;
    let first = first_failure(&f)?;
    let hung = &calls[before];
    let retries = &calls[before + 1..before + 7];
    let ctx = || evidence(&stub, &f);
    assert_eq!(hung.mode, "hang", "{}", ctx());
    // The undrain's batch joins the backlog before the hung call's
    // deadline, except on a slower machine (seen on Ubuntu 26.04 under the
    // gate's load): until it joins, the backlog is the hung message alone,
    // whose changes are the same, and keeps its Message-ID (FR-MAIL-3).
    let joined = retries
        .iter()
        .position(|c| body(c).contains(" uplink_undrained a"))
        .with_context(ctx)?;
    for (i, c) in retries[..joined].iter().enumerate() {
        assert!(
            subject(c).starts_with("PolyWAN delayed notifications"),
            "retry {i}\n{}",
            ctx()
        );
        assert_eq!(
            c.header("Message-ID"),
            hung.header("Message-ID"),
            "the hung message alone keeps its Message-ID, retry {i}\n{}",
            ctx()
        );
    }
    let id = retries[joined].header("Message-ID").context("Message-ID")?;
    assert_ne!(Some(id), hung.header("Message-ID"), "a new Message-ID\n{}", ctx());
    for (i, c) in retries.iter().enumerate().skip(joined) {
        assert!(
            subject(c).starts_with("PolyWAN delayed notifications"),
            "retry {i}\n{}",
            ctx()
        );
        assert_eq!(
            c.header("Message-ID"),
            Some(id),
            "the same Message-ID, retry {i}\n{}",
            ctx()
        );
        let (drained, undrained) = (body(c).find(" uplink_drained a"), body(c).find(" uplink_undrained a"));
        assert!(
            matches!((drained, undrained), (Some(d), Some(u)) if d < u),
            "both changes, oldest first, retry {i}\n{}",
            ctx()
        );
    }
    // Retries 1 to 5 failed, the sixth was accepted.
    for (i, c) in retries[..5].iter().enumerate() {
        assert_eq!(c.mode, "exit-75", "retry {i}\n{}", ctx());
    }
    assert!(accepted(&retries[5]), "the seventh call\n{}", ctx());
    // Each retry at the first point of the schedule after the previous
    // attempt's end: a point that passed while an attempt ran is skipped
    // (FR-MAIL-3; seen under the gate's load, 2026-11-08: a failing
    // attempt took 2 s, and the next retry came at 6 s, not 3 s). Without
    // a slow attempt, the points 0.2, 1, 3, 6, 9 and 12 s.
    let ends = log_times(&f.log(), "email submission failed");
    for (i, c) in retries.iter().enumerate() {
        let ended = after(*ends.get(i).context("the previous attempt's end")?, first);
        let point = (0..)
            .map(|k| Duration::from_millis(::polywan::mail::queue::retry_point(k) * 200))
            .find(|p| *p > ended)
            .expect("a later point");
        // The log's stamp of a failure follows the instant the daemon
        // schedules from by up to a millisecond (seen: a retry 0.5 ms
        // "early"): 5 ms of slack before the point.
        let since = after(c.at, first);
        assert!(
            since + Duration::from_millis(5) >= point && since < point + LATE,
            "retry {i}: {since:?} after the first failure, expected {point:?} (the previous attempt ended at {ended:?})\n{}",
            ctx()
        );
    }
    // After the acceptance: the status is clean, the metric 0, no retry.
    f.wait_status(
        &t,
        "email not failing in the status",
        Duration::from_secs(2),
        not_failing_shown,
    )
    .with_context(|| {
        format!(
            "{}\n{}",
            f.status().map(|s| s["notifications"].to_string()).unwrap_or_default(),
            ctx()
        )
    })?;
    wait_metric(&t, addr, "polywan_notifications_delayed 0", Duration::from_secs(2))?;
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        stub.calls()?.len(),
        before + 7,
        "no retry after the acceptance\n{}",
        ctx()
    );
    Ok(())
}

/// AS-85, a line coming back (FR-MAIL-3): while messages wait for a retry
/// that is 10 s away (the minute is 1 s: retries 1, 5, 15 s after the first
/// failure), B loses its upstream and gets it back; the transition to `up`,
/// decided by a passed round, starts the next retry at once, which the
/// stub accepts within 1 s of the event and before the schedule.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_a_line_back_retries_at_once() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let f = mail_polywan(&t, &stub, 1000, "", "")?;
    stub.script(&[Mode::Exit(75); 40])?;
    succeeded(f.drain("a", true, false)?)?;
    // The first failure and the retries at 1 and 5 s.
    f.wait_log(&t, "email submission failed", 3, Duration::from_secs(30))
        .with_context(|| evidence(&stub, &f))?;
    let first = first_failure(&f)?;
    let scheduled = first + Duration::from_secs(15);
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::B)?;
    f.wait_event(
        cursor,
        "path_state_changed",
        "uplink b ipv4: up -> down",
        1,
        Duration::from_secs(15),
    )?;
    let mark = stub.calls()?.len();
    stub.script(&[])?;
    t.upstream_up(Uplink::B)?;
    f.wait_event(
        cursor,
        "path_state_changed",
        "uplink b ipv4: down -> up (probes_recovered)",
        1,
        Duration::from_secs(20),
    )
    .with_context(|| evidence(&stub, &f))?;
    let up = event_time(&event_of(
        &f,
        cursor,
        "path_state_changed",
        "uplink b ipv4: down -> up",
    )?)?;
    let call = wait_accepted(&t, &stub, mark, "the accepted retry", Duration::from_secs(5), |_| true)
        .with_context(|| evidence(&stub, &f))?;
    assert!(
        subject(&call).starts_with("PolyWAN delayed notifications") && body(&call).contains(" uplink_drained a"),
        "{}",
        evidence(&stub, &f)
    );
    assert!(
        call.at <= up + Duration::from_secs(1),
        "the retry came {:?} after the line\n{}",
        after(call.at, up),
        evidence(&stub, &f)
    );
    assert!(
        call.at < scheduled - Duration::from_millis(500),
        "the retry was the scheduled one: {:?} after the first failure\n{}",
        after(call.at, first),
        evidence(&stub, &f)
    );
    Ok(())
}

/// The body of the one accepted summary among the calls after `mark`,
/// checked as AS-85 asks: first line, the start of the outage, the lines
/// back, and every needle.
fn check_summary(c: &Call, needles: &[&str], ctx: &str) {
    let text = body(c);
    assert!(
        text.starts_with("PolyWAN") && text.lines().next().is_some_and(|l| l.ends_with("outage summary")),
        "the first line\n{ctx}"
    );
    for needle in ["Connectivity was lost at", "Lines back, in order:"]
        .iter()
        .chain(needles)
    {
        assert!(text.contains(needle), "{needle:?} missing\n{ctx}");
    }
}

/// AS-85, a total outage with the stub failing (FR-MAIL-5): every path
/// down starts the outage (event, status with the paths down, the metric);
/// messages are delayed meanwhile (the minute is 1 s, so that the stub, set
/// to accept just before the lines return, meets no retry of its own); when
/// the lines come back the end is an event with its duration and paths, and
/// within the coalescing window plus 2 s one message is accepted, the
/// `PolyWAN outage summary`, with the delayed changes and the `outage_ended`
/// line; no delayed notifications are sent separately, and an ordinary
/// message in the window (a line back after the summary was composed)
/// repeats none of the summary's changes.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_a_total_outage_gives_one_summary() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let addr = "tcp:127.0.0.1:9761";
    let f = mail_polywan(&t, &stub, 1000, "", "[metrics]\nlisten = \"127.0.0.1:9761\"\n")?;
    stub.script(&[Mode::Exit(75); 50])?;
    succeeded(f.drain("a", true, false)?)?;
    f.wait_log(&t, "email submission failed", 1, Duration::from_secs(15))
        .with_context(|| evidence(&stub, &f))?;
    let first = first_failure(&f)?;
    let cursor = lose_everything(&t, &f).with_context(|| evidence(&stub, &f))?;
    f.wait_status(&t, "the outage in the status", Duration::from_secs(5), |s| {
        let o = &s["notifications"]["outage"];
        o["start"].is_string()
            && ["a ipv4", "b ipv4"]
                .iter()
                .all(|p| o["down"].as_array().is_some_and(|d| d.iter().any(|x| x == p)))
    })
    .with_context(|| f.status().map(|s| s["notifications"].to_string()).unwrap_or_default())?;
    wait_metric(&t, addr, "polywan_outage_active 1", Duration::from_secs(3))?;
    // A second message, during the outage.
    succeeded(f.drain("a", false, false)?)?;
    // Retries at 1 and 5 s have failed: the next is 10 s away.
    f.wait_log(&t, "email submission failed", 3, Duration::from_secs(20))
        .with_context(|| evidence(&stub, &f))?;
    assert!(
        first.elapsed()? < Duration::from_secs(12),
        "the setup took too long for the schedule: {:?}",
        first.elapsed()
    );
    let mark = stub.calls()?.len();
    stub.script(&[])?;
    restore_everything(&t)?;
    f.wait_event(cursor, "outage_ended", "", 1, Duration::from_secs(20))
        .with_context(|| evidence(&stub, &f))?;
    let seen = SystemTime::now();
    let ended = f
        .events_json(cursor)?
        .into_iter()
        .find(|e| e["type"] == "outage_ended")
        .context("outage_ended")?;
    assert!(ended["duration_seconds"].is_number(), "{ended}");
    assert!(ended["paths"].as_array().is_some_and(|p| !p.is_empty()), "{ended}");
    let ctx = || evidence(&stub, &f);
    let summary = wait_accepted(&t, &stub, mark, "the outage summary", Duration::from_secs(8), |c| {
        subject(c).starts_with("PolyWAN outage summary")
    })
    .with_context(ctx)?;
    assert!(
        after(summary.at, seen) <= COALESCE + Duration::from_secs(2),
        "the summary came {:?} after the end\n{}",
        after(summary.at, seen),
        ctx()
    );
    check_summary(
        &summary,
        &[" uplink_drained a", " uplink_undrained a", " outage_ended"],
        &ctx(),
    );
    // The whole window, however early the summary came.
    let end = seen + COALESCE + Duration::from_secs(2);
    if let Ok(left) = end.duration_since(SystemTime::now()) {
        std::thread::sleep(left + Duration::from_millis(200));
    }
    let calls = stub.calls()?;
    let later = &calls[mark..];
    let window: Vec<&Call> = later
        .iter()
        .filter(|c| after(c.at, seen) <= COALESCE + Duration::from_secs(2))
        .collect();
    // One summary; a line that comes back after the summary was composed
    // (the outage ends with the first line back) is a later change, sent
    // in an ordinary message of its own (seen under load: b up 1.5 s after
    // a): such a message may follow, but it must carry none of the
    // outage's changes and repeat none of the summary's (a change line
    // starts with its time, so an equal line is the same event).
    let changes = |c: &Call| -> Vec<String> {
        body(c)
            .lines()
            .filter(|l| l.starts_with(|ch: char| ch.is_ascii_digit()))
            .map(str::to_owned)
            .collect()
    };
    let summarised = changes(&summary);
    let outage_lines = [
        " uplink_drained a",
        " uplink_undrained a",
        " outage_started",
        " outage_ended",
    ];
    assert!(
        window.iter().all(|c| accepted(c))
            && window
                .iter()
                .filter(|c| subject(c).starts_with("PolyWAN outage summary"))
                .count()
                == 1
            && window
                .iter()
                .filter(|c| !subject(c).starts_with("PolyWAN outage summary"))
                .all(|c| {
                    !outage_lines.iter().any(|l| body(c).contains(l))
                        && !changes(c).iter().any(|l| summarised.contains(l))
                }),
        "exactly one summary after the end, and the outage's changes in it alone\n{}",
        ctx()
    );
    assert!(
        !later
            .iter()
            .any(|c| accepted(c) && subject(c).starts_with("PolyWAN delayed notifications")),
        "no delayed notifications sent separately\n{}",
        ctx()
    );
    f.wait_status(&t, "no outage in the status", Duration::from_secs(5), |s| {
        s["notifications"]["outage"].is_null()
    })?;
    wait_metric(&t, addr, "polywan_outage_active 0", Duration::from_secs(3))?;
    Ok(())
}

/// AS-85, a mail system that works during the outage (FR-MAIL-5): the
/// stub accepts, so the events of the outage (its start, a drain made
/// meanwhile) go out as ordinary `PolyWAN notification` messages while it
/// lasts; after the end one `PolyWAN outage summary` carries `outage_ended`,
/// which no other message holds.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_a_mail_system_reachable_during_the_outage() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let f = mail_polywan(&t, &stub, 200, "", "")?;
    let mark = stub.calls()?.len();
    let cursor = lose_everything(&t, &f).with_context(|| evidence(&stub, &f))?;
    // No other line to carry on: forced.
    succeeded(f.drain("a", true, true)?)?;
    let ordinary = wait_accepted(
        &t,
        &stub,
        mark,
        "the drain's ordinary message",
        Duration::from_secs(10),
        |c| body(c).contains(" uplink_drained a"),
    )
    .with_context(|| evidence(&stub, &f))?;
    assert!(
        subject(&ordinary).starts_with("PolyWAN notification"),
        "{}",
        evidence(&stub, &f)
    );
    assert!(
        !f.events_json(cursor)?.iter().any(|e| e["type"] == "outage_ended"),
        "the outage is still on"
    );
    restore_everything(&t)?;
    f.wait_event(cursor, "outage_ended", "", 1, Duration::from_secs(20))
        .with_context(|| evidence(&stub, &f))?;
    let seen = SystemTime::now();
    let ctx = || evidence(&stub, &f);
    let summary = wait_accepted(&t, &stub, mark, "the outage summary", Duration::from_secs(8), |c| {
        subject(c).starts_with("PolyWAN outage summary")
    })
    .with_context(ctx)?;
    assert!(
        after(summary.at, seen) <= COALESCE + Duration::from_secs(2),
        "the summary came {:?} after the end\n{}",
        after(summary.at, seen),
        ctx()
    );
    check_summary(&summary, &[" outage_ended"], &ctx());
    std::thread::sleep(Duration::from_secs(2));
    let calls = stub.calls()?;
    let holding: Vec<&Call> = calls[mark..]
        .iter()
        .filter(|c| accepted(c) && body(c).contains(" outage_ended"))
        .collect();
    assert_eq!(holding.len(), 1, "outage_ended in one message only\n{}", ctx());
    assert!(
        !calls[mark..]
            .iter()
            .any(|c| subject(c).starts_with("PolyWAN delayed notifications")),
        "nothing was delayed\n{}",
        ctx()
    );
    Ok(())
}

/// AS-85, without `outage_ended` selected (FR-MAIL-2, FR-MAIL-5): a total
/// outage with the stub failing and a change delayed; after the end, with
/// the stub accepting, the delayed changes arrive as `PolyWAN delayed
/// notifications`, and no summary is ever composed.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_without_outage_ended_no_summary() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let events = r#"events = ["daemon_started", "daemon_stopping", "config_reloaded", "reload_failed", "path_state_changed", "active_set_changed", "uplink_drained", "uplink_undrained", "status_degraded", "status_recovered", "outage_started"]
"#;
    let f = mail_polywan(&t, &stub, 200, events, "")?;
    stub.script(&[Mode::Exit(75); 60])?;
    succeeded(f.drain("a", true, false)?)?;
    f.wait_log(&t, "email submission failed", 1, Duration::from_secs(15))
        .with_context(|| evidence(&stub, &f))?;
    let cursor = lose_everything(&t, &f).with_context(|| evidence(&stub, &f))?;
    restore_everything(&t)?;
    f.wait_event(cursor, "outage_ended", "", 1, Duration::from_secs(20))
        .with_context(|| evidence(&stub, &f))?;
    let mark = stub.calls()?.len();
    stub.script(&[])?;
    let ctx = || evidence(&stub, &f);
    let delayed = wait_accepted(
        &t,
        &stub,
        mark,
        "the delayed notifications",
        Duration::from_secs(10),
        |c| subject(c).starts_with("PolyWAN delayed notifications"),
    )
    .with_context(ctx)?;
    assert!(body(&delayed).contains(" uplink_drained a"), "{}", ctx());
    assert!(body(&delayed).contains(" outage_started"), "{}", ctx());
    std::thread::sleep(Duration::from_secs(2));
    let calls = stub.calls()?;
    assert!(
        !calls
            .iter()
            .any(|c| subject(c).contains("outage summary") || body(c).contains(" outage_ended")),
        "no summary and no outage_ended line\n{}",
        ctx()
    );
    Ok(())
}

/// AS-85, a crash during a submission (FR-MAIL-5): the daemon is killed
/// while the stub holds the submission of a drain's message; the email
/// state, readable while the daemon is stopped, records it in progress, and
/// the next start submits it again with the same Message-ID, which the stub
/// now accepts.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_a_crash_during_a_submission_resends_it_with_its_message_id() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let mut f = mail_polywan(&t, &stub, 200, "", "")?;
    let before = stub.calls()?.len();
    stub.script(&[Mode::Hang])?;
    succeeded(f.drain("a", true, false)?)?;
    let calls = stub
        .wait_calls(&t, before + 1, Duration::from_secs(10))
        .with_context(|| evidence(&stub, &f))?;
    let hung = &calls[before];
    let id = hung
        .header("Message-ID")
        .context("Message-ID of the hung call")?
        .to_owned();
    assert!(body(hung).contains(" uplink_drained a"), "{}", evidence(&stub, &f));
    f.kill()?;
    let state = state_body(&f.state.join("email"), "email")?;
    assert!(
        !state["in_flight"].is_null(),
        "the submission in progress is recorded: {state}"
    );
    stub.script(&[])?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    let call = wait_accepted(
        &t,
        &stub,
        before + 1,
        "the submission again",
        Duration::from_secs(5),
        |c| c.header("Message-ID") == Some(id.as_str()),
    )
    .with_context(|| format!("Message-ID {id}\n{}", evidence(&stub, &f)))?;
    assert!(body(&call).contains(" uplink_drained a"), "{}", evidence(&stub, &f));
    Ok(())
}

/// AS-85, the shutdown flush failing (FR-MAIL-3, FR-MAIL-5): with the stub
/// failing and a backlog, the stop makes exactly one attempt, the backlog
/// once with the stop's `daemon_stopping` in it, and the email state (a 0600
/// file, format 1) keeps the backlog; the next start, with the stub
/// accepting, sends it soon after the first passed round.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_the_shutdown_flush_fails_and_the_state_survives_a_restart() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    // As mail_polywan, the daemon at debug: the flush's attempt is logged.
    let to = ["admin@example.com", "noc@example.org"];
    let mut f = t.prepare_polywan(&with(&notify_email(&stub.path, "coalesce = \"1s\"\n", &to, "")))?;
    f.set_env("POLYWAN_TEST_MAIL_TIMES", "1000,2000");
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    mail_ready(&t, &f, &stub)?;
    stub.script(&[Mode::Exit(75); 40])?;
    succeeded(f.drain("a", true, false)?)?;
    // The first failure and the retry at 1 s: the next is 4 s away.
    f.wait_log(&t, "email submission failed", 2, Duration::from_secs(15))
        .with_context(|| evidence(&stub, &f))?;
    // The log first: a retry counted in the calls logs its failure after
    // this offset.
    let since = f.log().len();
    let before = stub.calls()?.len();
    let status = f.stop()?;
    assert!(status.success(), "{status:?}\n{}", evidence(&stub, &f));
    let calls = stub.calls()?;
    // FR-MAIL-3: a running ordinary submission finishes, then the backlog
    // is submitted once. Under load on min the stop came when the next
    // retry was due (2026-11-23): that retry ran first, then the flush's
    // attempt. The log tells them apart: one flush attempt,
    // and with two attempts the retry's failure logged before it.
    let during = &calls[before..];
    let log = f.log()[since..].to_owned();
    let flush = "the shutdown flush submits";
    assert_eq!(
        log.matches(flush).count(),
        1,
        "one flush attempt\n{}",
        evidence(&stub, &f)
    );
    let retried = during.len() == 2
        && log
            .find("email submission failed")
            .is_some_and(|i| i < log.find(flush).unwrap_or(0));
    if retried {
        eprintln!("MEASURE a retry was running at the stop: two attempts");
    }
    assert!(
        during.len() == 1 || retried,
        "exactly one attempt during the stop, after a running retry\n{}",
        evidence(&stub, &f)
    );
    let attempt = &calls[calls.len() - 1];
    assert!(
        subject(attempt).starts_with("PolyWAN delayed notifications")
            && body(attempt).contains(" daemon_stopping")
            && body(attempt).contains(" uplink_drained a"),
        "the backlog once, with the stop's change\n{}",
        evidence(&stub, &f)
    );
    let file = f.state.join("email");
    let meta = std::fs::metadata(&file)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&file)?;
    assert_eq!(text.lines().next(), Some("polywan email 2 1"));
    assert!(!state_body(&file, "email")?["backlog"].is_null(), "{text}");
    stub.script(&[])?;
    f.start(&t)?;
    f.wait_status(&t, "the status socket", Duration::from_secs(30), |_| true)?;
    f.wait_event(0, "daemon_started", "", 1, Duration::from_secs(30))?;
    let sent = wait_accepted(
        &t,
        &stub,
        calls.len(),
        "the backlog after the restart",
        Duration::from_secs(5),
        |c| body(c).contains(" uplink_drained a") && body(c).contains(" daemon_stopping"),
    )
    .with_context(|| evidence(&stub, &f))?;
    assert!(
        subject(&sent).starts_with("PolyWAN delayed notifications"),
        "{}",
        evidence(&stub, &f)
    );
    Ok(())
}

/// AS-85, the email state file unwritable, then unreadable (FR-MAIL-5): a
/// directory in the file's place makes the write fail, which the status and
/// the finding `email_state_not_persisted` show within seconds while the
/// drain is applied and its email accepted; removing it, the next write
/// clears both. A file that does not decode, found at the next start, is
/// ignored with the finding and the log line `email_state_unreadable`, and
/// email works.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_state_file_unwritable_then_unreadable() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let mut f = mail_polywan(&t, &stub, 200, "", "")?;
    let file = f.state.join("email");
    let mark = stub.calls()?.len();
    // A directory in its place; a write between the two steps would make
    // the directory fail, so try again.
    let mut made = false;
    for _ in 0..20 {
        let _ = std::fs::remove_file(&file);
        if std::fs::create_dir(&file).is_ok() {
            made = true;
            break;
        }
    }
    assert!(made, "could not put a directory in the email state's place");
    succeeded(f.drain("a", true, false)?)?;
    f.wait_status(&t, "the state not persisted", Duration::from_secs(3), |s| {
        s["notifications"]["email"]["state_persisted"] == false
            && has_finding(s, ::polywan::doc::Code::EmailStateNotPersisted.as_str())
    })
    .with_context(|| {
        format!(
            "{}\n{}",
            f.status().map(|s| s.to_string()).unwrap_or_default(),
            excerpt(&f)
        )
    })?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::EmailStateNotPersisted);
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    wait_accepted(&t, &stub, mark, "the drain's email", Duration::from_secs(10), |c| {
        body(c).contains(" uplink_drained a")
    })
    .with_context(|| evidence(&stub, &f))?;
    std::fs::remove_dir(&file)?;
    f.wait_status(&t, "the state persisted again", Duration::from_secs(8), |s| {
        s["notifications"]["email"]["state_persisted"] == true
            && !has_finding(s, ::polywan::doc::Code::EmailStateNotPersisted.as_str())
    })
    .with_context(|| {
        format!(
            "{}\n{}",
            f.status().map(|s| s.to_string()).unwrap_or_default(),
            excerpt(&f)
        )
    })?;
    // Unreadable at the next start.
    f.stop()?;
    let _ = std::fs::remove_file(&file);
    std::fs::write(&file, "polywan email 2 1\n{not json")?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    let mark = stub.calls()?.len();
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the state unreadable", Duration::from_secs(5), |s| {
        has_finding(s, ::polywan::doc::Code::EmailStateUnreadable.as_str())
    })
    .with_context(|| {
        format!(
            "{}\n{}",
            f.status().map(|s| s.to_string()).unwrap_or_default(),
            excerpt(&f)
        )
    })?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::EmailStateUnreadable);
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::EmailStateUnreadable);
    // A is still drained: the undrain's email goes out.
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    succeeded(f.drain("a", false, false)?)?;
    wait_accepted(&t, &stub, mark, "the undrain's email", Duration::from_secs(10), |c| {
        body(c).contains(" uplink_undrained a")
    })
    .with_context(|| evidence(&stub, &f))?;
    Ok(())
}

/// AS-85, `cleanup` with messages waiting (FR-MAIL-5, IMPL-5): after a stop
/// with a backlog, `cleanup` leaves the email state (the same bytes) and the
/// drain state, and removes the health checkpoint.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_cleanup_keeps_the_email_state() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let mut f = mail_polywan(&t, &stub, 1000, "", "")?;
    stub.script(&[Mode::Exit(75); 40])?;
    succeeded(f.drain("a", true, false)?)?;
    f.wait_log(&t, "email submission failed", 1, Duration::from_secs(15))
        .with_context(|| evidence(&stub, &f))?;
    f.stop()?;
    let (email, drain, health) = (
        f.state.join("email"),
        f.state.join("drain.json"),
        f.state.join("health.json"),
    );
    for p in [&email, &drain, &health] {
        assert!(p.exists(), "{} exists after the stop", p.display());
    }
    assert!(!state_body(&email, "email")?["backlog"].is_null());
    let bytes = std::fs::read(&email)?;
    let out = f.cli_config(&["cleanup"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    assert_eq!(std::fs::read(&email)?, bytes, "the email state is unchanged");
    assert!(drain.exists(), "the drain state stays");
    assert!(!health.exists(), "the checkpoint is removed");
    Ok(())
}

/// AS-85, outages at startup (FR-MAIL-5). Every uplink's interface down at
/// the start: `outage_started` follows `daemon_started`, and the outage
/// ends only once the links are back and a round has passed. Then, with
/// every upstream down and the outage open, a warm restart (the checkpoint
/// kept) and a cold one (the checkpoint removed) leave the outage open, with
/// its start unchanged and no second `outage_started`, however optimistic
/// the paths start; it ends after a passed round, `outage_ended` carrying
/// the first run's start.
#[test]
#[ignore = "needs root and network namespaces"]
fn as85_startup_outages() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let to = ["admin@example.com", "noc@example.org"];
    let config = with(&notify_email(&stub.path, "coalesce = \"1s\"\n", &to, ""));
    let mut f = t.prepare_polywan(&config)?;
    f.set_env("POLYWAN_TEST_MAIL_TIMES", "200,2000");
    // (a) Both links down before the start.
    t.router_link(Uplink::A, false)?;
    t.router_link(Uplink::B, false)?;
    f.start(&t)?;
    f.wait_status(&t, "the status socket", Duration::from_secs(30), |_| true)
        .with_context(|| f.log())?;
    f.wait_event(0, "daemon_started", "", 1, Duration::from_secs(30))
        .with_context(|| f.log())?;
    f.wait_event(0, "outage_started", "", 1, Duration::from_secs(30))
        .with_context(|| format!("{:?}\n{}", f.events(), f.log()))?;
    let events = f.events()?;
    let seq = |kind: &str| events.iter().find(|(_, k, _)| k == kind).map(|e| e.0);
    assert!(
        seq("outage_started") > seq("daemon_started"),
        "outage_started after daemon_started: {events:?}"
    );
    assert!(outage_start(&f).is_ok(), "the outage in the status");
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        !f.events()?.iter().any(|(_, k, _)| k == "outage_ended"),
        "no end while the links are down: {:?}",
        f.events()
    );
    let restored = SystemTime::now();
    t.router_link(Uplink::A, true)?;
    t.router_link(Uplink::B, true)?;
    // The link's return deleted the gateways: DHCP gives them back.
    t.dhcp_renew(Uplink::A)?;
    t.dhcp_renew(Uplink::B)?;
    f.wait_event(0, "outage_ended", "", 1, Duration::from_secs(30))
        .with_context(|| format!("{:?}\n{}", f.events(), f.log()))?;
    let ended = f
        .events_json(0)?
        .into_iter()
        .find(|e| e["type"] == "outage_ended")
        .context("outage_ended")?;
    assert!(event_time(&ended)? >= restored, "the end came after the links: {ended}");
    assert!(ended["paths"].as_array().is_some_and(|p| !p.is_empty()), "{ended}");
    f.wait_status(&t, "no outage in the status", Duration::from_secs(5), |s| {
        s["notifications"]["outage"].is_null()
    })?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(15))?;
    // (b) and (c): the outage open across a restart, warm and cold.
    for cold in [false, true] {
        let what = if cold { "cold" } else { "warm" };
        let cursor = f.latest_event()?;
        t.upstream_down(Uplink::A)?;
        t.upstream_down(Uplink::B)?;
        f.wait_event(cursor, "outage_started", "", 1, Duration::from_secs(20))
            .with_context(|| format!("{what}: {}", excerpt(&f)))?;
        let start = outage_start(&f)?;
        f.stop()?;
        if cold {
            std::fs::remove_file(f.state.join("health.json"))?;
        } else {
            assert!(f.state.join("health.json").exists(), "the checkpoint is kept");
        }
        f.start(&t)?;
        f.wait_status(&t, "the status socket", Duration::from_secs(30), |_| true)
            .with_context(|| f.log())?;
        f.wait_event(0, "daemon_started", "", 1, Duration::from_secs(30))
            .with_context(|| f.log())?;
        assert_eq!(
            outage_start(&f)?,
            start,
            "{what}: the outage stays open from the first run"
        );
        std::thread::sleep(Duration::from_secs(4));
        let events = f.events()?;
        assert!(
            !events
                .iter()
                .any(|(_, k, _)| k == "outage_started" || k == "outage_ended"),
            "{what}: no second start and no end by optimism or checkpoint: {events:?}\n{}",
            excerpt(&f)
        );
        assert_eq!(outage_start(&f)?, start, "{what}: still the first run's start");
        restore_everything(&t)?;
        f.wait_event(0, "outage_ended", "", 1, Duration::from_secs(30))
            .with_context(|| format!("{what}: {:?}\n{}", f.events(), excerpt(&f)))?;
        let ended = f
            .events_json(0)?
            .into_iter()
            .find(|e| e["type"] == "outage_ended")
            .context("outage_ended")?;
        assert_eq!(ended["start"], start.as_str(), "{what}: the first run's start: {ended}");
        f.wait_status(&t, "no outage in the status", Duration::from_secs(5), |s| {
            s["notifications"]["outage"].is_null()
        })?;
        wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(15))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Hooks (FR-HOOK-2, FR-HOOK-3).

/// AS-93 (FR-HOOK-2, hook part): one recording hook for every type gets an
/// event with an uplink and a family and no code (a path going down) and an
/// event with a code (`detection_changed` of a foreign rule before
/// PolyWAN's range): `POLYWAN_OBJECT` is `KIND:NAME` of the event's object,
/// `POLYWAN_UPLINK` and `POLYWAN_FAMILY` are set exactly when the object
/// has them, `POLYWAN_CODE` exactly when the event has `code`,
/// `POLYWAN_REASON` exactly when it has `reason`, no other `POLYWAN_*`
/// variable, `PATH` as specified and nothing else in the environment (but
/// what the shell running the hook adds, as in AS-25), and the input is the
/// ring's event: checked for every run the hook had.
#[test]
#[ignore = "needs root and network namespaces"]
fn as93_hooks_get_the_object_and_the_code() -> Result<()> {
    let t = build();
    let hook = RecordingHook::new(&t, "hook")?;
    let f = t.start_polywan(&with(&hook.table(None)))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let cursor = f.latest_event()?;
    t.carrier_down(Uplink::B)?;
    f.wait_event(cursor, "path_state_changed", "", 1, Duration::from_secs(10))?;
    t.carrier_up(Uplink::B)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(15))?;
    t.router().sh("ip rule add priority 50 lookup 1234")?;
    f.wait_event(cursor, "detection_changed", "", 1, Duration::from_secs(10))?;
    t.router().sh("ip rule del priority 50")?;
    let code = ::polywan::doc::Code::ForeignRuleBeforeRange;
    let mut records = Vec::new();
    t.wait_for("the hook's runs", Duration::from_secs(15), || {
        records = hook.records()?;
        Ok(records
            .iter()
            .any(|r| r.event["type"] == "path_state_changed" && r.event["new"] == "down")
            && records
                .iter()
                .any(|r| r.event["type"] == "detection_changed" && r.event["code"] == code.as_str()))
    })?;
    // The same event as the ring's (FR-HOOK-2: FR-EV-2's JSON on stdin).
    let ring = f.events_json(0)?;
    for r in &records {
        assert_hook_environment(r).with_context(|| format!("{:#}", r.event))?;
        let e = ring
            .iter()
            .find(|e| e["seq"] == r.event["seq"])
            .with_context(|| format!("no event of the ring for {:#}", r.event))?;
        assert_eq!(e, &r.event, "the hook's input is the ring's event");
    }
    let down = records
        .iter()
        .find(|r| r.event["type"] == "path_state_changed" && r.event["new"] == "down")
        .context("the path event")?;
    let object = &down.event["object"];
    assert_eq!(object["uplink"], "b", "{down:#?}");
    assert_eq!(down.env.get("POLYWAN_UPLINK").map(String::as_str), Some("b"));
    assert_eq!(down.env.get("POLYWAN_FAMILY").map(String::as_str), Some("ipv4"));
    assert!(!down.env.contains_key("POLYWAN_CODE"), "{down:#?}");
    let found = records
        .iter()
        .find(|r| r.event["type"] == "detection_changed" && r.event["code"] == code.as_str())
        .context("the detection event")?;
    assert_eq!(
        found.env.get("POLYWAN_CODE").map(String::as_str),
        Some(code.as_str()),
        "{found:#?}"
    );
    let new: serde_json::Value = serde_json::from_str(found.env.get("POLYWAN_NEW").context("POLYWAN_NEW")?)?;
    assert_eq!(new, found.event["new"], "POLYWAN_NEW is the JSON of `new`");
    assert_eq!(new["state"], "active", "{found:#?}");
    Ok(())
}

/// Removes the router's `/etc/netns` directory, also when the case fails.
struct EtcGuard(PathBuf);

impl Drop for EtcGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Replaces the content of `path` in place (truncating the same inode: a
/// rename would not reach a bind mount of it).
fn rewrite(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).truncate(true).open(path)?;
    file.write_all(text.as_bytes())?;
    Ok(())
}

/// FR-HOOK-3, at run time: the hook user's account turns privileged while
/// the daemon runs. The daemon is a child of the test through
/// `ip netns exec`, which bind-mounts the files of the router's
/// `/etc/netns/<namespace>/` over `/etc` for the processes it starts (the
/// testbed's `Ns::command`), so `passwd` and `group` there are the daemon's
/// own (the suite's unit bind-mounts them likewise), rewritten in place:
/// the host's accounts are never touched. With UID 0, then with GID 0: no hook runs, the
/// status shows `hook_user_invalid` for `notify.hook_user`, the log has the
/// damped event's line (and no "hooks not run" line), `notify-test` reports
/// the refusal and a reload of the same configuration is refused while the
/// running one is kept; with the account right again hooks run and the
/// finding clears; with the account gone no hook runs, no finding, and the
/// log says the user was not found at each event.
#[test]
#[ignore = "needs root and network namespaces"]
fn fr_hook_3_hook_user_turned_privileged_at_run_time() -> Result<()> {
    use ::polywan::doc::Code;
    use ::polywan::doc::testing::{expect_code, expect_code_in_log};
    let t = build();
    let etc = t.netns_etc(testbed::plan::Node::Router);
    std::fs::create_dir_all(&etc)?;
    let _guard = EtcGuard(etc.clone());
    let (passwd, group) = (etc.join("passwd"), etc.join("group"));
    let host_passwd = std::fs::read_to_string("/etc/passwd")?;
    let host_group = std::fs::read_to_string("/etc/group")?;
    let accounts = |uid: u32, gid: u32| format!("{host_passwd}pwhook:x:{uid}:{gid}::/nonexistent:/usr/sbin/nologin\n");
    let groups = format!("{host_group}pwhook:x:60123:\n");
    std::fs::write(&passwd, accounts(60123, 60123))?;
    std::fs::write(&group, &groups)?;
    let hook = RecordingHook::new(&t, "hook")?;
    let hooks = format!(
        "[notify]\nhook_user = \"pwhook\"\n{}",
        hook.table(Some(&["uplink_drained", "uplink_undrained"]))
    );
    let f = t.start_polywan(&with(&hooks))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;

    // Drains and undrains b in turn; the kind of event it gave.
    let mut drained = false;
    let mut flip = |f: &Polywan| -> Result<&'static str> {
        let kind = if drained { "uplink_undrained" } else { "uplink_drained" };
        let cursor = f.latest_event()?;
        succeeded(f.drain("b", !drained, false)?)?;
        drained = !drained;
        f.wait_event(cursor, kind, "", 1, Duration::from_secs(5))?;
        Ok(kind)
    };
    let runs = |kind: &str| -> Result<usize> { Ok(hook.of(kind)?.len()) };
    let ran = |kind: &str, n: usize| {
        t.wait_for("the hook's run", Duration::from_secs(10), || Ok(runs(kind)? == n))
            .with_context(|| f.log())
            .map(|_| ())
    };
    // A refused run: once the notifier's decision is visible (`decided`),
    // a short margin in which a hook started anyway would have recorded.
    let refused = |what: &str, decided: &dyn Fn() -> Result<bool>| -> Result<()> {
        t.wait_for(what, Duration::from_secs(10), decided)
            .with_context(|| f.log())?;
        std::thread::sleep(Duration::from_millis(1000));
        Ok(())
    };
    let invalid = |s: &serde_json::Value| {
        s["findings"]["entries"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["code"] == Code::HookUserInvalid.as_str()).cloned())
    };

    // The account is right: a hook runs for each.
    ran(flip(&f)?, 1)?;
    ran(flip(&f)?, 1)?;
    assert!(invalid(&f.status()?).is_none());

    // UID 0, then GID 0 with a non-zero UID.
    for (what, text, reason) in [
        ("UID 0", accounts(0, 60123), "has UID 0"),
        ("GID 0", accounts(60123, 0), "has GID 0"),
    ] {
        rewrite(&passwd, &text)?;
        let before = (runs("uplink_drained")?, runs("uplink_undrained")?);
        flip(&f)?;
        // The event's resolution shows the refusal in the status.
        refused(&format!("{what}: the refusal shown"), &|| {
            Ok(invalid(&f.status()?)
                .and_then(|x| x["summary"].as_str().map(|s| s.contains(reason)))
                .unwrap_or(false))
        })?;
        assert_eq!(
            (runs("uplink_drained")?, runs("uplink_undrained")?),
            before,
            "{what}: a hook ran\n{}",
            f.log()
        );
        let s = f.status()?;
        let finding =
            invalid(&s).with_context(|| format!("{what}: no hook_user_invalid: {:#}", s["findings"]["entries"]))?;
        expect_code(&s["findings"]["entries"], Code::HookUserInvalid);
        assert_eq!(
            (&finding["object"]["kind"], &finding["object"]["name"]),
            (&serde_json::json!("setting"), &serde_json::json!("notify.hook_user")),
            "{what}: {finding:#}"
        );
        assert!(
            finding["summary"].as_str().is_some_and(|x| x.contains(reason)),
            "{what}: {finding:#}"
        );
        let log = f.log();
        expect_code_in_log(&log, Code::HookUserInvalid);
        assert_eq!(
            log.matches("hook_user_invalid detected").count(),
            1,
            "{what}: the damped event's line, once\n{log}"
        );
        assert!(!log.contains("hooks not run"), "{what}: {log}");
        // The notification test reports the refusal.
        let text = polywan::output_text(&f.notify_test()?);
        assert!(text.contains(reason), "{what}: notify-test\n{text}");
        // A reload of the same configuration is refused, the running one kept.
        let out = f.reload_cli()?;
        assert!(
            !out.status.success() && polywan::output_text(&out).contains(reason),
            "{what}: reload\n{}",
            polywan::output_text(&out)
        );
        f.ensure_running()?;
        assert!(
            invalid(&f.status()?).is_some(),
            "{what}: the running configuration kept"
        );
    }

    // The account right again: hooks run, the finding clears.
    rewrite(&passwd, &accounts(60123, 60123))?;
    ran(flip(&f)?, 2)?;
    f.wait_status(&t, "the finding cleared", Duration::from_secs(3), |s| {
        invalid(s).is_none()
    })?;
    f.wait_log(&t, "hook_user_invalid cleared", 1, Duration::from_secs(12))?;
    let out = f.notify_test()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));

    // The account gone: no hook, no finding, "not found" at each event.
    rewrite(&passwd, &host_passwd)?;
    rewrite(&group, &host_group)?;
    let before = (runs("uplink_drained")?, runs("uplink_undrained")?);
    let not_found = "hooks not run: hook user \"pwhook\" not found";
    for n in 1..=2 {
        flip(&f)?;
        refused("the user not found, logged", &|| {
            Ok(f.log().matches(not_found).count() >= n)
        })?;
    }
    assert_eq!(
        (runs("uplink_drained")?, runs("uplink_undrained")?),
        before,
        "{}",
        f.log()
    );
    assert!(
        invalid(&f.status()?).is_none(),
        "{:#}",
        f.status()?["findings"]["entries"]
    );
    let log = f.log();
    assert!(log.matches(not_found).count() >= 2, "at each event\n{log}");
    Ok(())
}
