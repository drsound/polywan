//! The CLI commands that use the API (§9): they read only the socket, never
//! the configuration, so that they need no access to the root-owned file.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use hyper::{Method, StatusCode};
use serde_json::Value;

use crate::api::{self, client};
use crate::config::{Config, Diagnostic, Resolved, resolve};
use crate::doc::Document;
use crate::doc::answer::{CheckAnswer, FollowNotice, NoticeKind, ReloadAnswer};
use crate::doc::{Channel, CheckFinding, CheckResult, ReloadResult};
use std::sync::Arc;

/// `println!` for the CLI's output: a closed standard output (`polywan
/// status | head -1`) ends the process quietly with the status of a
/// SIGPIPE death, where `println!` would panic (resetting SIGPIPE needs
/// unsafe code).
#[macro_export]
macro_rules! say {
    ($($arg:tt)*) => {
        $crate::cli::write_stdout(format_args!($($arg)*), true)
    };
}

/// See [`say!`]; `newline: false` writes the text as it is.
pub fn write_stdout(args: std::fmt::Arguments<'_>, newline: bool) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let written = out
        .write_fmt(args)
        .and_then(|()| if newline { out.write_all(b"\n") } else { Ok(()) })
        .and_then(|()| out.flush());
    if let Err(e) = written {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(141);
        }
        eprintln!("polywan: writing the output: {e}");
        std::process::exit(1);
    }
}

/// Reads and validates a configuration file offline, for the commands that
/// need it.
pub fn load(path: &Path) -> Result<Config> {
    crate::config::load(path)
        .map(|c| c.config)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// [`load`] for the offline commands that act as root on what the
/// configuration names (`cleanup`, offline `forget`): the configuration,
/// the state directory and nft_path trusted as at startup (FR-CFG-5).
pub fn load_trusted(path: &Path) -> Result<Config> {
    let cfg = load(path)?;
    let trust = crate::checks::trusted(path, &cfg);
    if let Some(e) = trust.errors().first() {
        bail!("{e}");
    }
    Ok(cfg)
}

/// The bindings recorded in the configuration's state directory, read
/// only (FR-MARK-4); none without a manifest.
fn recorded_bindings(cfg: &Config) -> Result<Vec<crate::config::Binding>> {
    let dir = crate::state::StateDir {
        path: cfg.state_dir.clone(),
    };
    let m = dir
        .manifest()
        .map_err(|e| anyhow::anyhow!(crate::state::unrecognised_coded(&e)))?;
    Ok(m.map(|m| m.bindings).unwrap_or_default())
}

/// [`load`], resolved against the bindings of the state directory, so
/// that the numbers are those the daemon uses (`export-nft`).
pub fn load_resolved(path: &Path) -> Result<Resolved> {
    let cfg = load(path)?;
    let recorded = recorded_bindings(&cfg)?;
    resolve(Arc::new(cfg), &recorded).map_err(|e| anyhow::anyhow!("{}", crate::config::refusal_text(path, &e)))
}

/// A configuration that `check-config` rejected: its output says why, and
/// the command exits with status 1 (§9).
#[derive(Debug)]
pub struct Rejected;

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the configuration was rejected")
    }
}

impl std::error::Error for Rejected {}

/// `check-config` (§9, FR-CFG-8): the file's validation and, without
/// `offline`, the trust of what it names, the accounts, the compatibility
/// with the state directory and the system checks, changing nothing.
/// Prints the result; a rejected configuration is [`Rejected`].
pub async fn check_config(path: &Path, offline: bool, json: bool, lock: &Path) -> Result<()> {
    let (digest, diagnostics) = check_candidate(path, offline, lock).await?;
    let accepted = !diagnostics.iter().any(Diagnostic::is_error);
    if json {
        let answer = check_answer(path, digest, &diagnostics);
        answer.print();
    } else {
        print_grouped(&diagnostics);
        crate::say!("{}: {}", path.display(), if accepted { "valid" } else { "invalid" });
    }
    if accepted { Ok(()) } else { Err(Rejected.into()) }
}

/// The JSON output of `check-config` (FR-CFG-8).
fn check_answer(path: &Path, digest: Option<String>, diagnostics: &[Diagnostic]) -> CheckAnswer {
    let findings: Vec<CheckFinding> = diagnostics
        .iter()
        .filter_map(|d| d.finding(Channel::CheckConfig, path))
        .collect();
    CheckAnswer {
        result: if diagnostics.iter().any(Diagnostic::is_error) {
            CheckResult::Rejected
        } else {
            CheckResult::Accepted
        },
        digest,
        findings,
    }
}

/// Where the documentation of this release explains each code (FR-API-7's
/// "Limits and compatibility").
pub(crate) fn codes_documentation() -> String {
    format!(
        "{}/blob/v{}/docs/limits.md#finding-codes",
        env!("CARGO_PKG_REPOSITORY"),
        env!("CARGO_PKG_VERSION")
    )
}

/// Where the documentation of this release explains what the service's
/// sandbox forbids hooks and the mail program, and how to allow it.
pub(crate) fn sandbox_documentation() -> String {
    format!(
        "{}/blob/v{}/docs/troubleshooting.md#a-hook-or-the-mail-program-fails-only-under-the-service",
        env!("CARGO_PKG_REPOSITORY"),
        env!("CARGO_PKG_VERSION")
    )
}

/// The human output of `check-config` (§9): grouped by code, each finding
/// as its summary (after its line, if any), then its detail below it, and
/// where each code is explained; `sysctl_changes_planned` on one line
/// (§4.6), its detail in `--json`.
fn print_grouped(diagnostics: &[Diagnostic]) {
    let mut codes: Vec<_> = diagnostics.iter().map(|d| (d.severity, d.code)).collect();
    codes.sort();
    codes.dedup();
    for (severity, code) in codes {
        let one_line = one_line(code);
        if !one_line {
            crate::say!("{} {}:", severity.as_str(), code.as_str());
        }
        for d in diagnostics.iter().filter(|d| d.code == code && d.severity == severity) {
            if one_line {
                crate::say!("{} {}: {}", severity.as_str(), code.as_str(), d.summary());
            } else {
                crate::say!("  {}\n    {}", summary_line(d), d.detail());
            }
        }
    }
    if !diagnostics.is_empty() {
        crate::say!("Each code is explained at {}", codes_documentation());
    }
}

/// Whether the human `check-config` shows a code's findings on one line
/// each, severity, code and summary (`sysctl_changes_planned`, §4.6),
/// their detail in `--json` only.
pub(crate) fn one_line(code: crate::doc::Code) -> bool {
    code == crate::doc::Code::SysctlChangesPlanned
}

/// A diagnostic's summary after its line, if any.
pub(crate) fn summary_line(d: &Diagnostic) -> String {
    match d.line {
        Some(l) => format!("line {l}: {}", d.summary()),
        None => d.summary().to_owned(),
    }
}

/// The digest of the bytes captured, if any, and every diagnostic of the
/// candidate (FR-CFG-8): the steps of a reload, the compatibility with the
/// state directory instead of the running configuration, and online the
/// system checks.
async fn check_candidate(path: &Path, offline: bool, lock: &Path) -> Result<(Option<String>, Vec<Diagnostic>)> {
    match crate::config::capture(path) {
        Err(e) => Ok((None, vec![Diagnostic::unreadable(&e)])),
        Ok(c) => check_captured(path, &c, offline, lock).await,
    }
}

/// [`check_candidate`] of bytes already captured from `path` (the
/// diagnostic report checks the bytes it shows, FR-API-9).
pub(crate) async fn check_captured(
    path: &Path,
    capture: &crate::config::Capture,
    offline: bool,
    lock: &Path,
) -> Result<(Option<String>, Vec<Diagnostic>)> {
    if offline {
        return Ok((
            Some(capture.digest.clone()),
            crate::config::check(capture).map_or_else(|d| d, |c| c.warnings),
        ));
    }
    // The state directory, read only, never created (FR-CFG-8): its
    // structural settings and the bindings that resolution gives back.
    let mut manifest = None;
    let state = |cfg: &Config| {
        let m = crate::state::StateDir {
            path: cfg.state_dir.clone(),
        }
        .manifest()
        .map_err(|e| {
            let (summary, detail) = crate::state::unrecognised_texts(&e);
            vec![Diagnostic::error(
                crate::doc::Code::StateUnrecognised,
                crate::doc::Object::daemon(),
                "state_dir",
                summary,
                detail,
            )]
        })?;
        let bindings = m.as_ref().map(|m| m.bindings.clone()).unwrap_or_default();
        manifest = m;
        Ok(bindings)
    };
    // FR-CFG-4's reload rule while the daemon runs: the state directory
    // cannot change (FR-CFG-8).
    let (running, uncompared) = match running_state_dir(lock) {
        Running::No => (None, None),
        Running::At(path) => (Some(path), None),
        Running::Uncompared(d) => (None, Some(d)),
    };
    let (digest, validated) =
        crate::worker::validate_captured(path, capture, None, running.as_deref(), state, None, &[]);
    let (resolved, mut out) = match validated {
        Ok(v) => v,
        Err(d) => return Ok((digest, d)),
    };
    out.extend(uncompared);
    if let Some(conflict) = manifest.as_ref().and_then(|m| m.check(&resolved)) {
        let (summary, detail) = conflict.texts();
        out.push(Diagnostic::error(
            crate::doc::Code::ManifestConflict,
            crate::doc::Object::setting("routing"),
            "routing",
            summary,
            detail,
        ));
    }
    // FR-GRP-1, FR-GRP-2, FR-CFG-15: the groups' availability, the bus and
    // what the system manager shows of the unit groups.
    out.extend(crate::groups::online::check_config(&resolved).await.items);
    match crate::daemon::check_system(&resolved, manifest.is_none(), crate::state::runtime_dir(lock)).await {
        Ok(system) => {
            out.extend(system.items);
            for n in system.notes {
                tracing::warn!("{n}");
            }
        }
        // FR-CFG-8: still one answer, with the digest of the capture.
        Err(e) => out.push(Diagnostic::not_checked(format!("the system checks failed: {e:#}"))),
    }
    Ok((digest, out))
}

/// The state directory of a running daemon, which a candidate cannot
/// change, as on reload (FR-CFG-4).
enum Running {
    No,
    At(PathBuf),
    /// It runs but its record cannot be compared: the refusal saying so,
    /// since accepting the candidate would promise what the reload refuses
    /// (FR-CFG-8).
    Uncompared(Diagnostic),
}

/// [`Running`], from the instance lock and the run's record.
fn running_state_dir(lock: &Path) -> Running {
    let refuse = |m: String| {
        Running::Uncompared(Diagnostic::error(
            crate::doc::Code::ConfigInvalid,
            crate::doc::Object::daemon(),
            "state_dir",
            "state_dir cannot be compared with the running PolyWAN's",
            m,
        ))
    };
    let holder = match crate::state::InstanceLock::holder(lock) {
        Ok(None) => return Running::No,
        Ok(Some(pid)) => pid,
        Err(e) => {
            return refuse(format!(
                "Run check-config again; if it fails again, check the instance lock {} and its directory. Why: whether PolyWAN runs cannot be checked ({e}), so state_dir cannot be compared with the running one.",
                lock.display()
            ));
        }
    };
    // The record is the running daemon's only when its process holds the
    // lock: `cleanup` and the offline commands hold it too.
    let runtime = crate::state::runtime_dir(lock);
    let uncompared = |why: String| {
        refuse(format!(
            "Run check-config again once the command holding the instance lock (process {holder}) has ended; if that process is PolyWAN, restart it. Why: {why}, so state_dir cannot be compared with the running one."
        ))
    };
    match crate::state::state_dir_record(runtime) {
        Ok(Some(r)) if r.pid == holder => Running::At(r.state_dir),
        Ok(Some(r)) => uncompared(format!(
            "the record of the state directory in {} is process {}'s",
            runtime.display(),
            r.pid
        )),
        Ok(None) => uncompared(format!("no record of the state directory is in {}", runtime.display())),
        Err(e) => uncompared(format!("the record of the state directory cannot be read ({e})")),
    }
}

/// The server's message in an error response (FR-API-3).
fn error_text(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap_or("request failed")
}

/// The failed steps of a `partial` answer, for a message.
fn failed_steps(steps: &Value) -> String {
    let steps: Vec<String> = steps
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let errno = s["errno"].as_i64().map(|e| format!(" (errno {e})")).unwrap_or_default();
            format!(
                "{} {}{errno}",
                s["kind"].as_str().unwrap_or("?"),
                s["operation"].as_str().unwrap_or("?")
            )
        })
        .collect();
    steps.join("; ")
}

/// `GET` on a socket, as JSON; any status but 200 is an error with the
/// server's message.
pub(crate) async fn get(socket: &Path, path: &str, timeout: Duration) -> Result<Value> {
    let (status, body) = client::request(socket, Method::GET, path, None, timeout)
        .await
        .with_context(|| socket.display().to_string())?;
    let v: Value = serde_json::from_slice(&body).context("the response is not JSON")?;
    if !status.is_success() {
        bail!("{}: {}", status, error_text(&v));
    }
    Ok(v)
}

/// A response of the API as received (§9, FR-API-3).
pub(crate) struct Response {
    pub status: StatusCode,
    body: hyper::body::Bytes,
    /// The body parsed; `Null` when it is not JSON (an HTTP layer's answer
    /// without a body, FR-API-4).
    pub value: Value,
}

impl Response {
    /// With `--json`, the body exactly as received, when it is JSON: every
    /// body PolyWAN writes is a document of the schema (FR-API-5).
    pub fn print(&self) {
        if self.value.is_null() {
            return;
        }
        let text = String::from_utf8_lossy(&self.body);
        crate::say!("{}", text.trim_end());
    }

    /// A refusal or a failure: `what`, the code (the HTTP status without
    /// an error body) and the server's message.
    fn refused(&self, what: &str) -> anyhow::Error {
        match self.value["error"]["code"].as_str() {
            Some(code) => anyhow::anyhow!("{what}: {code}: {}", error_text(&self.value)),
            None => anyhow::anyhow!("{what}: {}", self.status),
        }
    }
}

/// One request of a command (§9): with `json`, the body received is
/// printed as it is, whatever its status; without a response, nothing is
/// printed.
pub(crate) async fn call(
    socket: &Path,
    method: Method,
    path: &str,
    body: Option<String>,
    timeout: Duration,
    json: bool,
) -> Result<Response, client::Error> {
    let (status, body) = client::request(socket, method, path, body, timeout).await?;
    let r = Response {
        status,
        value: serde_json::from_slice(&body).unwrap_or_default(),
        body,
    };
    if json {
        r.print();
    }
    Ok(r)
}

/// [`call`] with the socket named in a failure.
async fn command(
    socket: &Path,
    method: Method,
    path: &str,
    body: Option<String>,
    timeout: Duration,
    json: bool,
) -> Result<Response> {
    call(socket, method, path, body, timeout, json)
        .await
        .with_context(|| socket.display().to_string())
}

/// `status` (§9, FR-API-6): the document as it is with `json`, the human
/// form otherwise, with each finding's detail and the other sections when
/// `details`.
pub async fn status(socket: &Path, json: bool, details: bool) -> Result<()> {
    let r = command(socket, Method::GET, "/v1/status", None, api::DEADLINE, json).await?;
    if r.status != StatusCode::OK {
        return Err(r.refused("status"));
    }
    if !json {
        crate::status_text::print(&r.value, details, std::time::SystemTime::now());
    }
    Ok(())
}

fn print_event(e: &Value) {
    let text = |k: &str| e[k].as_str().unwrap_or("");
    crate::say!("{} #{} {} {}", text("time"), e["seq"], text("type"), text("message"));
}

/// A page of `GET /v1/events`, its events kept as the daemon wrote them.
#[derive(serde::Deserialize)]
struct Page {
    instance: String,
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    latest: u64,
    events: Vec<Box<serde_json::value::RawValue>>,
}

/// `events`: the history, then with `follow` each new event; with `json`,
/// one JSON object per line: the events as the API returns them, and a
/// `notice` record for a restart (`reset`) or evicted events (`truncated`).
/// A follower outlives the daemon's stops and restarts: while the socket
/// does not answer, it asks again every second.
pub async fn events(socket: &Path, follow: bool, json: bool) -> Result<()> {
    // Without `follow`, the history is what exists at the first answer:
    // up to its newest event.
    let mut history_end: Option<u64> = None;
    let mut instance: Option<String> = None;
    let mut after: Option<u64> = None;
    let mut waiting = false;
    loop {
        let mut query = Vec::new();
        if let Some(i) = &instance {
            query.push(format!("instance={i}"));
        }
        if let Some(a) = after {
            query.push(format!("after={a}"));
        }
        let wait = if follow && instance.is_some() {
            api::MAX_WAIT
        } else {
            Duration::ZERO
        };
        if !wait.is_zero() {
            query.push(format!("wait={}", wait.as_secs()));
        }
        let path = format!("/v1/events?{}", query.join("&"));
        let r = match call(socket, Method::GET, &path, None, api::DEADLINE + wait, false).await {
            Ok(r) => r,
            Err(e) if follow && unavailable(&e) => {
                if !waiting {
                    eprintln!("polywan: {}: {e}; waiting for the daemon", socket.display());
                    waiting = true;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(e) => return Err(e).with_context(|| socket.display().to_string()),
        };
        waiting = false;
        if r.status != StatusCode::OK {
            if json {
                r.print();
            }
            return Err(r.refused("events"));
        }
        let page: Page = serde_json::from_slice(&r.body).context("the response is not an events page")?;
        let notice = |notice: NoticeKind, text: &str| {
            if json {
                let instance = page.instance.clone();
                FollowNotice { notice, instance }.print();
            } else {
                crate::say!("({text})");
            }
        };
        if instance.is_some() && page.reset {
            notice(
                NoticeKind::Reset,
                "the daemon restarted: events from the start of its history",
            );
            // Without `follow`, the history read was the earlier run's.
            if !follow {
                return Ok(());
            }
        }
        if page.truncated {
            notice(NoticeKind::Truncated, "older events were evicted from the history");
        }
        let end = *history_end.get_or_insert(page.latest);
        let mut last = None;
        for raw in &page.events {
            let e: Value = serde_json::from_str(raw.get()).unwrap_or_default();
            if !follow && e["seq"].as_u64().is_some_and(|s| s > end) {
                return Ok(());
            }
            if json {
                crate::say!("{}", raw.get());
            } else {
                print_event(&e);
            }
            last = e["seq"].as_u64().or(last);
        }
        after = next_cursor(after, page.reset, last, page.latest);
        // A page holds at most 1000 events and 4 MiB (FR-API-2): without
        // `follow`, the history ends at its newest event at the first
        // answer, or at an empty page (evicted meanwhile, or a restart).
        let done = page.events.is_empty() || after.is_some_and(|a| a >= end);
        instance = Some(page.instance);
        if !follow && done {
            return Ok(());
        }
    }
}

/// The cursor after a page (FR-API-2): its last event; a reset drops the
/// earlier run's cursor; a page without events whose `latest` is beyond
/// the cursor (events left out for their size) moves it to `latest`, so
/// that the next request waits instead of answering the same page again.
fn next_cursor(after: Option<u64>, reset: bool, last: Option<u64>, latest: u64) -> Option<u64> {
    let after = if reset { None } else { after };
    match last {
        Some(seq) => Some(seq),
        None if latest > after.unwrap_or(0) => Some(latest),
        None => after,
    }
}

/// Whether a request failed because no daemon answers on the socket (not
/// listening, gone, or closed during the exchange) rather than because
/// access was denied or the daemon refused it.
fn unavailable(e: &client::Error) -> bool {
    match e {
        client::Error::Connect(e) => no_daemon(e),
        client::Error::Exchange(_) => true,
    }
}

/// Whether connecting failed because nothing listens on the socket.
fn no_daemon(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
}

/// `drain` and `undrain` (FR-API-3): complete only once applied.
pub async fn drain(socket: &Path, name: &str, drain: bool, force: bool, json: bool) -> Result<()> {
    let action = if drain { "drain" } else { "undrain" };
    let body = (drain && force).then(|| r#"{"force": true}"#.to_owned());
    let path = format!("/v1/uplinks/{name}/{action}");
    let r = command(socket, Method::POST, &path, body, api::DEADLINE, json).await?;
    let v = &r.value;
    if r.status != StatusCode::OK {
        return Err(r.refused(&format!("{action} {name}")));
    }
    if v["result"] != "applied" {
        // FR-REC-5: recorded, not fully applied; PolyWAN keeps retrying.
        bail!(
            "{action} {name}: {}: failed steps: {}",
            v["result"].as_str().unwrap_or("unknown"),
            failed_steps(&v["failed_steps"])
        );
    }
    if json {
        return Ok(());
    }
    crate::say!(
        "uplink {name} {}, applied in generation {}",
        if drain { "drained" } else { "undrained" },
        v["generation"]
    );
    // FR-SEL-4: the strategies left without candidates, and what their
    // policies now do.
    for s in v["strategies_without_candidates"].as_array().into_iter().flatten() {
        let then = match s["last_resort"].as_str() {
            Some("block" | "ready") => "its policies' connections are rejected",
            _ => "its policies' connections take the default stage",
        };
        crate::say!(
            "strategy {} has no {} candidate left (last_resort = {}): {then}",
            s["strategy"].as_str().unwrap_or("?"),
            s["family"].as_str().unwrap_or("?"),
            s["last_resort"]
        );
    }
    Ok(())
}

/// `portal-login` (FR-PORTAL-1, FR-PORTAL-2, FR-API-3): opens, extends or
/// ends the window; complete once applied.
pub async fn portal_login(socket: &Path, uplink: &str, length: Option<&str>, end: bool, json: bool) -> Result<()> {
    let (path, body) = if end {
        (format!("/v1/uplinks/{uplink}/portal-login/end"), None)
    } else {
        (
            format!("/v1/uplinks/{uplink}/portal-login"),
            length.map(|l| serde_json::json!({ "for": l }).to_string()),
        )
    };
    let r = command(socket, Method::POST, &path, body, api::DEADLINE, json).await?;
    let v = &r.value;
    if r.status != StatusCode::OK {
        return Err(r.refused(&format!("portal-login {uplink}")));
    }
    if !json {
        print_portal_login(v, uplink, end);
    }
    // FR-REC-5: recorded, not fully applied; PolyWAN keeps retrying (the
    // answer printed first).
    if v["result"] != "applied" {
        bail!(
            "portal-login {uplink}: {}: failed steps: {}",
            v["result"].as_str().unwrap_or("unknown"),
            failed_steps(&v["failed_steps"])
        );
    }
    Ok(())
}

/// The human form of a portal-login answer.
fn print_portal_login(v: &Value, uplink: &str, end: bool) {
    if end {
        if v["ended"].as_bool() == Some(true) {
            crate::say!("portal-login window on {uplink} ended");
        } else {
            crate::say!("no portal-login window was open on {uplink}");
        }
    } else {
        crate::say!(
            "portal-login window on {uplink} open until {}",
            v["end"].as_str().unwrap_or("?")
        );
        let routed: Vec<&str> = v["routed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !routed.is_empty() {
            crate::say!(
                "new connections that no policy claims go through {uplink} for {}",
                routed.join(" and ")
            );
        }
        for s in v["suspended"].as_array().into_iter().flatten() {
            let family = s["family"].as_str().unwrap_or("?");
            match s["reason"].as_str().unwrap_or("?") {
                "installing" => crate::say!("{family}: the route through {uplink} is still being applied"),
                reason => crate::say!("{family} waits until {uplink}'s path is ready (now: {reason})"),
            }
        }
        match v["direct_traffic_allowed"].as_bool() {
            Some(true) => crate::say!("the kill switch allows direct traffic through {uplink} for the window"),
            Some(false) => crate::say!(
                "the kill switch does not allow direct traffic through {uplink} yet: PolyWAN is still applying it"
            ),
            None => {}
        }
        crate::say!(
            "open an ordinary http:// page in a browser to reach the login page; end the window with polywan portal-login {uplink} --end"
        );
    }
}

/// FR-CFG-8's object of a reload whose outcome the client cannot know.
fn print_unknown_reload() {
    let unknown = ReloadAnswer {
        result: ReloadResult::Unknown,
        digest: None,
        findings: Vec::new(),
        generation: None,
    };
    unknown.print();
}

/// `reload` (FR-API-3, FR-CFG-8, FR-CFG-9): the findings, or the applied
/// generation; with `if_digest`, only if the file still has that digest;
/// with `json`, FR-CFG-8's object.
pub async fn reload(socket: &Path, if_digest: Option<&str>, json: bool) -> Result<()> {
    let body = if_digest.map(|d| serde_json::json!({ "if_digest": d }).to_string());
    let r = match call(socket, Method::POST, "/v1/reload", body, api::DEADLINE, false).await {
        Ok(r) => r,
        // A reload that changes the control socket's path or access closes
        // this connection when it commits, before the answer (IMPL-10).
        Err(client::Error::Exchange(e)) => {
            if json {
                print_unknown_reload();
            }
            bail!(
                "{}: no answer ({e}): the outcome of the reload is unknown; a change of the control socket's path or access closes the connection that requested it, and `polywan events` shows config_reloaded or reload_failed",
                socket.display()
            )
        }
        Err(e) => return Err(e).with_context(|| socket.display().to_string()),
    };
    let v = &r.value;
    // FR-CFG-8: `busy` may have been taken; the client cannot tell from
    // the message, so the outcome is `unknown` (A2).
    if r.status == StatusCode::SERVICE_UNAVAILABLE && v["error"]["code"] == "busy" {
        if json {
            print_unknown_reload();
        }
        bail!(
            "reload: unknown: {}; `polywan events` shows config_reloaded or reload_failed",
            error_text(v)
        );
    }
    if json {
        r.print();
    }
    if v.get("result").is_none() {
        return Err(r.refused("reload"));
    }
    if json {
        if v["result"] != "applied" {
            bail!("reload: {}", v["result"].as_str().unwrap_or("unknown"));
        }
        return Ok(());
    }
    // FR-CFG-8: `rejected` with the findings that refused it, `partial`
    // with the failed steps.
    if v["result"] != "applied" {
        let mut message = format!("reload: {}", v["result"].as_str().unwrap_or("unknown"));
        for f in v["findings"].as_array().into_iter().flatten() {
            message += &format!(
                "\n{} ({}): {}",
                f["summary"].as_str().unwrap_or_default(),
                f["code"].as_str().unwrap_or_default(),
                f["detail"].as_str().unwrap_or_default()
            );
        }
        bail!("{message}");
    }
    crate::say!("configuration reloaded, applied in generation {}", v["generation"]);
    Ok(())
}

/// `reset-udp-flows` (FR-UDP-6): the counts per uplink, or a dry run's
/// candidates; exits with 1 when flows could not be ended or the reset
/// stopped partway.
pub async fn reset_udp_flows(socket: &Path, uplink: Option<&str>, dry_run: bool, json: bool) -> Result<()> {
    let body = serde_json::json!({"uplink": uplink, "dry_run": dry_run}).to_string();
    // FR-API-4: the daemon may wait up to RESET_WAIT for the outcome.
    let wait = api::RESET_WAIT + api::DEADLINE;
    let r = command(socket, Method::POST, "/v1/udp-flows/reset", Some(body), wait, json).await?;
    let v = &r.value;
    if r.status != StatusCode::OK {
        return Err(r.refused("reset-udp-flows"));
    }
    let n = |c: &serde_json::Value, k: &str| c[k].as_u64().unwrap_or(0);
    if !json {
        for u in v["uplinks"].as_array().into_iter().flatten() {
            let (name, c) = (u["uplink"].as_str().unwrap_or("?"), &u["counts"]);
            if dry_run {
                crate::say!(
                    "uplink {name}: {} flows would be reset ({} other UDP flows left alone)",
                    n(c, "selected"),
                    n(c, "excluded")
                );
                for f in u["candidates"].as_array().into_iter().flatten() {
                    let at = |a: &str, p: &str| -> String {
                        let ip = f[a].as_str().and_then(|s| s.parse().ok());
                        let port = f[p].as_u64().and_then(|p| u16::try_from(p).ok());
                        match (ip, port) {
                            (Some(ip), Some(port)) => std::net::SocketAddr::new(ip, port).to_string(),
                            _ => "?".to_owned(),
                        }
                    };
                    crate::say!(
                        "  udp {} -> {}",
                        at("source", "source_port"),
                        at("destination", "destination_port")
                    );
                }
                if n(u, "not_listed") > 0 {
                    crate::say!("  ({} more not listed)", n(u, "not_listed"));
                }
            } else {
                crate::say!(
                    "uplink {name}: {} selected, {} deleted, {} ended meanwhile, {} refused, {} excluded, {} failed",
                    n(c, "selected"),
                    n(c, "deleted"),
                    n(c, "ended"),
                    n(c, "refused"),
                    n(c, "excluded"),
                    n(c, "failed")
                );
            }
        }
    }
    let c = &v["counts"];
    if !dry_run && n(c, "refused") > 0 && !json {
        crate::say!(
            "{} accelerated flows were refused by the kernel (before Linux 6.1.32); run the reset again later",
            n(c, "refused")
        );
    }
    // A5: the counts so far of a reset that could not complete.
    if let Some(why) = v["stopped"].as_str() {
        bail!("reset-udp-flows: stopped before it completed: {why}");
    }
    if n(c, "failed") > 0 {
        bail!(
            "reset-udp-flows: {} flows could not be ended (see the daemon's log)",
            n(c, "failed")
        );
    }
    Ok(())
}

/// `forget KIND NAME` (FR-MARK-4, §9): through the control socket while
/// the daemon runs; offline only when no daemon listens, never after a
/// permission or protocol failure. `incomplete` exits with 1 (FR-API-3).
pub async fn forget(
    socket: &Path,
    kind: crate::config::BindingKind,
    name: &str,
    json: bool,
    config: &Path,
    lock: &Path,
) -> Result<()> {
    let what = format!("forget {} {name}", kind.word());
    let body = serde_json::json!({"kind": kind, "name": name}).to_string();
    let answer = match call(socket, Method::POST, "/v1/forget", Some(body), api::DEADLINE, json).await {
        Ok(r) if r.status != StatusCode::OK => return Err(r.refused(&what)),
        Ok(r) => r.value,
        Err(client::Error::Connect(e)) if no_daemon(&e) => {
            let answer = forget_offline(config, kind, name, lock).await?;
            if json {
                answer.print();
            }
            serde_json::to_value(answer)?
        }
        Err(e) => return Err(anyhow::anyhow!("{}: {e} (not retried offline)", socket.display())),
    };
    if !json && answer["result"] == "released" {
        crate::say!(
            "{} {name:?} forgotten; number {} can be reused",
            kind.word(),
            answer["number"]
        );
        if let Some(n) = answer["cleared"].as_u64() {
            crate::say!("its conntrack label bit was cleared on {n} connections");
        }
    }
    // FR-MARK-4: sockets still carrying a forgotten group's value keep it
    // until they close.
    if !json
        && answer["result"] == "released"
        && kind == crate::config::BindingKind::Group
        && answer["sockets_left"].is_null()
    {
        crate::say!(
            "if programs of group {name:?} are still running, restart them before another group takes number {}: PolyWAN could not check whether their sockets still carry it (the socket tables could not be read in full; PolyWAN's log says why), and a socket keeps the number until it closes",
            answer["number"]
        );
    }
    if answer["sockets_left"] == true {
        eprintln!(
            "polywan forget: warning: sockets still carry group {name:?}'s number {}: they keep it until they close, and a group that takes the number next would claim their traffic; restart the programs that hold them",
            answer["number"]
        );
    }
    if answer["result"] != "released" {
        bail!(
            "{what}: {}: {}",
            answer["result"].as_str().unwrap_or("unknown"),
            answer["reason"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

/// Offline: root, the trusted configuration and the instance lock
/// (FR-MARK-4, IMPL-6); the manifest must be one this release recognises.
/// An uplink's label clear runs here, then its id is released (design
/// note 10 D6): no daemon applies a table meanwhile, and the clear checks
/// that no rule left in the kernel (a table kept at the last stop
/// included) still writes the bit.
async fn forget_offline(
    path: &Path,
    kind: crate::config::BindingKind,
    name: &str,
    lock: &Path,
) -> Result<crate::doc::answer::ForgetAnswer> {
    if !nix::unistd::geteuid().is_root() {
        bail!("forget without a running daemon needs root");
    }
    let cfg = load_trusted(path)?;
    let _lock = crate::state::InstanceLock::acquire(lock).map_err(|e| anyhow::anyhow!("{e}; stop the daemon first"))?;
    let dir = crate::state::StateDir {
        path: cfg.state_dir.clone(),
    };
    let mut m = dir
        .manifest()
        .map_err(|e| anyhow::anyhow!(crate::state::unrecognised_coded(&e)))?
        .ok_or_else(|| anyhow::anyhow!("no manifest in {}: nothing is recorded", cfg.state_dir.display()))?;
    let mut answer = crate::worker::forget(&dir, &mut m, kind, name, &cfg, crate::groups::pins::dir())
        .map_err(|(code, e)| anyhow::anyhow!("forget {} {name}: {}: {e}", kind.word(), code.as_str()))?;
    let pending = m.pending_clears.iter().find(|p| p.key == name).cloned();
    if let (crate::config::BindingKind::Uplink, Some(p), None) = (kind, pending, &answer.reason) {
        let done = crate::flows::clear(64 + p.number, &cfg.firewall.nft_path, &crate::flows::Cancel::default()).await;
        answer.cleared = Some(done.cleared);
        match done.incomplete {
            Some(why) => answer.reason = Some(why),
            None => {
                crate::worker::release(&dir, &mut m, &p.key, p.number, &p.since).map_err(|e| anyhow::anyhow!(e))?;
                answer.result = crate::doc::ForgetResult::Released;
            }
        }
    }
    // FR-MARK-4: a released group's sockets.
    if let Some(n) = answer.released_group() {
        answer.sockets_left =
            crate::sockets::carrying(cfg.routing.fwmark_mask, crate::model::FieldValue::group(n)).await;
    }
    Ok(answer)
}

/// Prints a test's reports unless `quiet`; an error if a channel did not
/// succeed or none is configured (FR-MAIL-4).
pub fn print_reports(reports: &[crate::notifytest::Report], quiet: bool) -> Result<()> {
    use crate::notifytest::Outcome;
    if reports.is_empty() {
        bail!("no notification channel is configured");
    }
    let mut failed = 0;
    for r in reports {
        if r.outcome != Outcome::Succeeded {
            failed += 1;
        }
        if quiet {
            continue;
        }
        let name = match &r.program {
            Some(p) => format!("{} {p}", r.channel),
            None => r.channel.clone(),
        };
        let mut line = format!(
            "{name}: {}",
            match r.outcome {
                Outcome::Succeeded => "succeeded",
                Outcome::Failed => "failed",
                Outcome::TimedOut => "timed out",
                Outcome::NotStarted => "not started",
            }
        );
        if let Some(c) = r.exit_status.filter(|c| *c != 0) {
            line += &format!(", exit status {c}");
        }
        if let Some(s) = r.signal {
            line += &format!(", killed by signal {s}");
        }
        if let Some(e) = &r.error {
            line += &format!(": {e}");
        }
        crate::say!("{line}");
        // Another program's bytes: control characters never reach the
        // terminal (Mythos I8).
        for l in r.stderr.lines() {
            crate::say!("  stderr: {}", crate::doc::printable(l, l.len()));
        }
        if r.stderr_truncated {
            crate::say!("  stderr: [truncated]");
        }
    }
    if failed > 0 {
        bail!("{failed} of {} channels failed", reports.len());
    }
    Ok(())
}

/// How long `notify-test` waits: the daemon bounds the test by its budget
/// (60 s plus the hooks' timeouts), which the client cannot know without
/// reading the configuration.
const NOTIFY_TEST_WAIT: Duration = Duration::from_secs(3600);

/// `notify-test` (FR-MAIL-4), through the control socket.
pub async fn notify_test(socket: &Path, json: bool) -> Result<()> {
    let r = command(socket, Method::POST, "/v1/notify-test", None, NOTIFY_TEST_WAIT, json).await?;
    if r.status != StatusCode::OK {
        return Err(r.refused("notify-test"));
    }
    let reports: Vec<crate::notifytest::Report> =
        serde_json::from_value(r.value["channels"].clone()).context("the response has no channel reports")?;
    let printed = print_reports(&reports, json);
    if printed.is_err() && !json && !reports.is_empty() {
        crate::say!(
            "Check each failed channel's error above. If PolyWAN runs under the packaged systemd unit, its sandbox may block the program: the checks and exceptions are in {}",
            sandbox_documentation()
        );
    }
    printed
}

/// `notify-test --offline` (FR-MAIL-4): as root, with trusted executables
/// and the instance lock, outside the service's sandbox.
pub async fn notify_test_offline(path: &Path, lock: &Path) -> Result<()> {
    if !nix::unistd::geteuid().is_root() {
        bail!("notify-test --offline needs root");
    }
    let cfg = load(path)?;
    let errors = crate::checks::runnable(path, &cfg, &crate::subprocess::inherited_descriptors()).errors();
    if let Some(e) = errors.first() {
        bail!("{e}");
    }
    let _lock = crate::state::InstanceLock::acquire(lock)
        .map_err(|e| anyhow::anyhow!("{e}; while the daemon runs, use notify-test without --offline"))?;
    eprintln!(
        "WARNING: offline test: the service's sandbox was not exercised; only `polywan notify-test` through the daemon tests it"
    );
    let channels = crate::notifytest::Channels {
        sendmail: crate::mail::Sendmail::default(),
        slots: std::sync::Arc::new(tokio::sync::Semaphore::new(crate::hooks::CONCURRENCY)),
        instance: crate::events::instance_id(),
        times: crate::test_hooks::mail_times(crate::mail::Times::default()),
        hook_user: None,
    };
    let reports = crate::notifytest::run(&cfg.notify, &channels)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    print_reports(&reports, false)
}

/// `polywan attach NAME --pid PID` (FR-GRP-3): one request, no retries.
pub async fn attach_launcher(socket: &Path, name: &str, pid: u32, json: bool) -> Result<()> {
    use crate::groups::handshake::{Outcome, Reading, read};
    let body = serde_json::json!({"launcher": name, "pid": pid}).to_string();
    let timeout = crate::groups::handshake::REQUEST_TIMEOUT;
    let r = command(socket, Method::POST, "/v1/attach", Some(body), timeout, json).await?;
    match read(r.status, &r.value) {
        Reading::Outcome(Outcome::Attached) => Ok(()),
        Reading::Outcome(Outcome::AttachedUnrecorded) => {
            eprintln!(
                "polywan attach: warning: attached, but PolyWAN could not record it (its log says why): after a restart of PolyWAN, polywan status shows its coverage as unknown"
            );
            Ok(())
        }
        // FR-API-3: only unavailable groups leave a launcher's process
        // unattached; any other reason is not this request's answer.
        Reading::Outcome(Outcome::Unattached(r)) if r == crate::doc::UnattachedReason::GroupsUnavailable => {
            eprintln!("polywan attach: warning: not attached ({})", r.as_str());
            Ok(())
        }
        Reading::Outcome(Outcome::Unattached(r)) => bail!(
            "PolyWAN's answer (unattached, {}) is not one this request can receive; check that the installed polywan binary is the running daemon's release",
            r.as_str()
        ),
        Reading::Outcome(Outcome::Refused(code, m)) => bail!("refused ({}): {m}", code.as_str()),
        Reading::Busy(m) | Reading::Uninterpretable(m) => bail!("{m}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::Code;
    use crate::doc::testing::expect_code;

    /// The follower's cursor (PK17-2, PK17-5): the last event, past events
    /// left out for their size, and from scratch after a restart, also
    /// when the new run's first page is empty.
    #[test]
    fn the_cursor_moves_past_left_out_events_and_restarts() {
        assert_eq!(next_cursor(Some(4), false, Some(9), 9), Some(9));
        assert_eq!(next_cursor(Some(9), false, None, 9), Some(9), "nothing new");
        assert_eq!(next_cursor(Some(9), false, None, 10), Some(10), "10 left out");
        assert_eq!(next_cursor(None, false, None, 3), Some(3), "only left-out events");
        assert_eq!(next_cursor(Some(100), true, None, 0), None, "a new run without events");
        assert_eq!(
            next_cursor(Some(100), true, None, 2),
            Some(2),
            "a new run's left-out events"
        );
        assert_eq!(next_cursor(Some(100), true, Some(5), 5), Some(5));
    }

    fn candidate(name: &str, text: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("polywan-cli-{}-{name}", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p
    }

    /// AS-58 (offline part of the `--json` output): a rejected and an
    /// accepted candidate, each with the digest of the bytes read and its
    /// findings with file, line and key (FR-CFG-8).
    #[tokio::test]
    async fn as58_check_config_json_has_result_digest_and_findings() {
        let bad = candidate(
            "bad.toml",
            "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\nprioriy = 1\n[uplink.ipv4]\n",
        );
        let (digest, d) = check_candidate(&bad, true, Path::new("/nonexistent/lock"))
            .await
            .unwrap();
        assert_eq!(digest, Some(crate::config::digest(&std::fs::read(&bad).unwrap())));
        let v = serde_json::to_value(check_answer(&bad, digest, &d)).unwrap();
        assert_eq!(v["result"], "rejected");
        expect_code(&v, Code::ConfigInvalid);
        let f = &v["findings"][0];
        assert_eq!(
            (f["severity"].as_str(), f["key"].as_str()),
            (Some("error"), Some("prioriy"))
        );
        assert_eq!(f["line"].as_u64(), Some(4), "{f}");
        assert_eq!(f["file"].as_str(), bad.to_str());
        // Accepted with a warning: no line has a priority (FR-CFG-14).
        let good = candidate(
            "good.toml",
            "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
        );
        let (digest, d) = check_candidate(&good, true, Path::new("/nonexistent/lock"))
            .await
            .unwrap();
        let v = serde_json::to_value(check_answer(&good, digest.clone(), &d)).unwrap();
        assert_eq!(v["result"], "accepted");
        assert_eq!(v["digest"].as_str(), digest.as_deref());
        expect_code(&v, Code::NoDefaultLines);
        assert_eq!(v["findings"][0]["severity"], "warning");
        // A file that cannot be read has no digest.
        let (digest, d) = check_candidate(
            Path::new("/nonexistent/polywan.toml"),
            true,
            Path::new("/nonexistent/lock"),
        )
        .await
        .unwrap();
        assert_eq!(digest, None);
        assert!(d[0].is_error());
        for p in [bad, good] {
            let _ = std::fs::remove_file(p);
        }
    }
}
