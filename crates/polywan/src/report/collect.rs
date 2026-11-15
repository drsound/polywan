//! FR-API-9's collectors, each bounded (10 s, and a cap on what it keeps):
//! subprocesses, the API's status and events, netlink's rules and routes,
//! the journal, and the sources of the host and server names. They return
//! raw material; nothing here is shown before the report's redaction.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use hyper::Method;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::api::client;
use crate::model::Family;
use crate::netlink::msg;

/// Each collector's deadline.
pub const DEADLINE: Duration = Duration::from_secs(10);
/// The journal's: reading a large journal from a cold cache takes longer
/// (10.7 s for 3.9 GB in 87 files, 0.2 s once cached; FR-API-9).
pub const JOURNAL_DEADLINE: Duration = Duration::from_secs(30);
/// What a subprocess's output may hold.
pub const OUTPUT: usize = 2 << 20;
/// Rules and routes per family.
pub const RULES: usize = 2000;
pub const ROUTES: usize = 5000;
/// The kernel's `local` table, left out (its routes are the machine's own
/// addresses, which the interfaces section shows).
const LOCAL_TABLE: u32 = 255;
/// The journal's lines and the events kept.
pub const JOURNAL_LINES: usize = 2000;
pub const EVENTS: usize = 200;

/// Which records a cut keeps (rules and routes: the first; a journal: the
/// newest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    Head,
    Tail,
}

/// A subprocess's run.
#[derive(Debug, Default)]
pub struct Run {
    /// `None` when it was killed at the deadline or could not be waited for.
    pub status: Option<i32>,
    /// The first [`OUTPUT`] bytes (empty when the lines went to a sink).
    pub stdout: Vec<u8>,
    /// Lines longer than the cap, dropped whole (a sink's).
    pub dropped_lines: usize,
    /// The output went beyond the cap (its last partial line dropped).
    pub cut: bool,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// The programs PolyWAN runs for the report are looked up in this fixed
/// list of directories, never in the caller's `PATH`.
pub fn program(name: &str) -> Option<PathBuf> {
    crate::subprocess::PATH
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

/// Where a subprocess's standard output goes.
pub(crate) enum Out<'a> {
    /// Its first `cap` bytes, the cut line dropped.
    Head(usize),
    /// Each complete line as it is read, without its newline; `None` for a
    /// line longer than [`OUTPUT`], dropped whole (counted too); a last
    /// line without a newline is complete at the end.
    Lines(&'a mut dyn FnMut(Option<&[u8]>)),
}

/// Reads `stream` into `out`.
pub(crate) async fn read_out<R: AsyncRead + Unpin>(
    mut stream: R,
    out: &mut Out<'_>,
    run: &mut Run,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    let (mut partial, mut over) = (Vec::new(), false);
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        match out {
            Out::Head(cap) => {
                let room = cap.saturating_sub(run.stdout.len());
                run.stdout.extend_from_slice(&buf[..n.min(room)]);
                run.cut |= n > room;
            }
            Out::Lines(line) => {
                for piece in buf[..n].split_inclusive(|b| *b == b'\n') {
                    let complete = piece.last() == Some(&b'\n');
                    let body = if complete { &piece[..piece.len() - 1] } else { piece };
                    if !over {
                        partial.extend_from_slice(body);
                        if partial.len() > OUTPUT {
                            over = true;
                            partial = Vec::new();
                        }
                    }
                    if complete {
                        if over {
                            run.dropped_lines += 1;
                            line(None);
                            over = false;
                        } else {
                            line(Some(&partial));
                        }
                        partial.clear();
                    }
                }
            }
        }
    }
    match out {
        Out::Lines(line) => {
            if over {
                run.dropped_lines += 1;
                line(None);
            } else if !partial.is_empty() {
                line(Some(&partial));
            }
        }
        Out::Head(_) if run.cut => {
            // The cut line is dropped, never printed partially.
            let end = run.stdout.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
            run.stdout.truncate(end);
        }
        Out::Head(_) => {}
    }
    Ok(())
}

/// Runs `program` with `args`: no shell, an environment of `PATH` and the
/// C locale only, no input, `/` as working directory, [`DEADLINE`], its
/// output capped at [`OUTPUT`] and its standard error at 64 KiB.
pub async fn run(program: &Path, args: &[&str]) -> std::io::Result<Run> {
    run_out(program, args, Out::Head(OUTPUT), DEADLINE).await
}

/// [`run`] handing each line of the output to `line` as it is read.
pub async fn run_lines(
    program: &Path,
    args: &[&str],
    deadline: Duration,
    line: &mut dyn FnMut(Option<&[u8]>),
) -> std::io::Result<Run> {
    run_out(program, args, Out::Lines(line), deadline).await
}

async fn run_out(program: &Path, args: &[&str], mut out: Out<'_>, deadline: Duration) -> std::io::Result<Run> {
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", crate::subprocess::PATH)
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let mut run = Run::default();
    let mut err = Run::default();
    let work = async {
        let read = async {
            match stdout {
                Some(s) => read_out(s, &mut out, &mut run).await,
                None => Ok(()),
            }
        };
        let errs = async {
            match stderr {
                Some(s) => read_out(s, &mut Out::Head(64 * 1024), &mut err).await,
                None => Ok(()),
            }
        };
        let (a, b) = tokio::join!(read, errs);
        a.and(b)?;
        child.wait().await
    };
    match tokio::time::timeout(deadline, work).await {
        Ok(status) => {
            let status = status?;
            run.status = status.code();
        }
        Err(_) => run.timed_out = true,
    }
    run.stderr = err.stdout;
    Ok(run)
}

/// The first line of a subprocess's output, whole, for a one-line cause:
/// it is cut, if at all, after its redaction.
pub fn first_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_owned()
}

/// Why an API request failed, in words (FR-API-9: the daemon not
/// answering, with the error; a permission denied, with sudo).
pub fn api_failure(socket: &Path, e: &client::Error) -> String {
    match e {
        client::Error::Connect(io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
            format!("permission denied on {}: run it with sudo", socket.display())
        }
        client::Error::Connect(io) => format!("the daemon is not answering on {} ({io})", socket.display()),
        client::Error::Exchange(x) => format!("the daemon's answer on {} failed ({x})", socket.display()),
    }
}

/// `GET /v1/status`, as JSON.
pub async fn status(socket: &Path) -> Result<Value, String> {
    get(socket, "/v1/status", "the status is not JSON").await
}

/// A `GET` of `path`, as JSON (`not_json` when the body is not).
async fn get(socket: &Path, path: &str, not_json: &str) -> Result<Value, String> {
    let (code, body) = client::request(socket, Method::GET, path, None, DEADLINE)
        .await
        .map_err(|e| api_failure(socket, &e))?;
    let v: Value = serde_json::from_slice(&body).map_err(|_| not_json.to_owned())?;
    if !code.is_success() {
        return Err(format!(
            "the daemon refused the request ({code}: {})",
            v["error"]["message"].as_str().unwrap_or("no message")
        ));
    }
    Ok(v)
}

/// The recent events (FR-API-9 (4)).
#[derive(Debug, Default)]
pub struct Events {
    pub instance: String,
    /// The newest [`EVENTS`] complete events read, oldest first.
    pub events: Vec<Value>,
    /// Older events read and left out.
    pub left_out: usize,
    /// The API's `truncated`: history the daemon no longer held.
    pub truncated: bool,
    /// The reading stopped before the newest event.
    pub incomplete: bool,
    /// The server names PolyWAN's texts carry in every event read, the
    /// ones left out included (FR-API-9 (d)).
    pub names: Vec<String>,
}

/// One request without a cursor, `limit=1000`; at most two more after the
/// last sequence number when a page stops before the newest event; an
/// instance change restarts once.
pub async fn events(socket: &Path) -> Result<Events, String> {
    for attempt in 0..2 {
        let mut out = Events::default();
        let mut all: Vec<Value> = Vec::new();
        let mut after: Option<u64> = None;
        let mut restarted = false;
        for request in 0..3 {
            let path = match after {
                Some(a) => format!("/v1/events?instance={}&after={a}&limit=1000", out.instance),
                None => "/v1/events?limit=1000".to_owned(),
            };
            let mut page = get(socket, &path, "the events are not JSON").await?;
            let instance = page["instance"].as_str().unwrap_or_default().to_owned();
            if request > 0 && (instance != out.instance || page["reset"].as_bool() == Some(true)) {
                restarted = true;
                break;
            }
            out.instance = instance;
            out.truncated |= page["truncated"].as_bool() == Some(true);
            let latest = page["latest"].as_u64().unwrap_or(0);
            let events = match page["events"].take() {
                Value::Array(a) => a,
                _ => Vec::new(),
            };
            if let Some(last) = events.last().and_then(|e| e["seq"].as_u64()) {
                after = Some(last);
            }
            let empty = events.is_empty();
            // Events left out for their size end the history: the cursor
            // moves past them (`truncated` says they are missing).
            if empty {
                after = Some(after.map_or(latest, |a| a.max(latest)));
            }
            all.extend(events);
            let reached = after.is_none_or(|a| a >= latest);
            if reached || empty {
                out.incomplete = !reached;
                break;
            }
            out.incomplete = request == 2;
        }
        if restarted {
            if attempt == 0 {
                continue;
            }
            return Err("the daemon restarted while the report was written".to_owned());
        }
        for e in &all {
            names_in_texts(&e.to_string(), &mut out.names);
        }
        out.left_out = all.len().saturating_sub(EVENTS);
        out.events = all.split_off(out.left_out);
        return Ok(out);
    }
    Err("the daemon restarted while the report was written".to_owned())
}

/// The machine's host names (FR-API-9 (e)): the kernel's, `/etc/hostname`'s
/// and the names of the lines of `/etc/hosts` that name the host.
pub fn host_names(root: &Path) -> Vec<String> {
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    for t in [read("proc/sys/kernel/hostname"), read("etc/hostname")] {
        if let Some(n) = t
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .find(|l| !l.is_empty())
        {
            names.push(n.to_owned());
        }
    }
    let known = |n: &str, names: &[String]| {
        let n = n.trim_end_matches('.');
        names.iter().any(|h| {
            let h = h.trim_end_matches('.');
            h.eq_ignore_ascii_case(n) || h.split('.').next().is_some_and(|s| s.eq_ignore_ascii_case(n))
        })
    };
    let hosts = read("etc/hosts");
    let mut more = Vec::new();
    for line in hosts.lines() {
        let fields: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .skip(1)
            .collect();
        if fields.iter().any(|f| known(f, &names)) {
            more.extend(fields.iter().map(|f| (*f).to_owned()));
        }
    }
    names.extend(more);
    names.sort();
    names.dedup();
    names
}

/// The server names that PolyWAN's own texts carry (FR-API-9 (d)):
/// `wireguard_endpoint_name`'s summary and detail, `tailscale_not_connected`'s
/// detail, wherever they appear in `text`.
pub fn names_in_texts(text: &str, out: &mut Vec<String>) {
    let host = |s: &str| -> Option<String> {
        let s = s.trim().trim_end_matches('.');
        (!s.is_empty() && s.len() <= 253 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)))
            .then(|| s.to_owned())
    };
    let between = |text: &str, open: &str, close: &str, out: &mut Vec<String>| {
        let mut found = Vec::new();
        between_raw(text, open, close, 260, &mut found);
        out.extend(found.iter().filter_map(|s| host(s.as_str())));
    };
    // endpoints::texts: "{o}'s server {h} is given by name", "the name {h}
    // cannot be resolved"; tailscale::texts: "its control server
    // ({host}:{port})".
    between(text, "'s server ", " is given by name", out);
    between(text, "so the name ", " cannot be resolved", out);
    let mut control = Vec::new();
    between_raw(text, "its control server (", ")", 270, &mut control);
    for c in control {
        let h = match c.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => c.as_str(),
        };
        out.extend(host(h.trim_start_matches('[').trim_end_matches(']')));
    }
}

/// Every text of at most `max` bytes between `open` and `close`.
fn between_raw(text: &str, open: &str, close: &str, max: usize, out: &mut Vec<String>) {
    let mut from = 0;
    while let Some(i) = text[from..].find(open) {
        let s = from + i + open.len();
        match text[s..].find(close).map(|k| s + k).filter(|e| e - s <= max) {
            Some(e) => {
                out.push(text[s..e].to_owned());
                from = e;
            }
            None => from = s,
        }
    }
}

/// The journal of `polywan.service` in the current boot (FR-API-9 (10)).
#[derive(Debug)]
pub enum Journal {
    /// Lines `TIME PRIORITY MESSAGE` (raw: redacted when rendered), the
    /// older lines left out, and the journal's warnings about what it
    /// could not read (a partial journal).
    Read {
        lines: Vec<String>,
        left_out: usize,
        warnings: Vec<String>,
    },
    /// Why there is nothing to show.
    Unavailable(String),
}

const PRIORITIES: [&str; 8] = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

/// Reads the journal, telling an access failure, a partial journal and
/// an empty result apart; access is attempted, never inferred.
pub async fn journal() -> Journal {
    let Some(journalctl) = program("journalctl") else {
        return Journal::Unavailable("journalctl is not installed".to_owned());
    };
    let n = JOURNAL_LINES.to_string();
    let args = [
        "-u",
        "polywan.service",
        "-b",
        "-n",
        n.as_str(),
        "-o",
        "json",
        "--all",
        "--output-fields=MESSAGE,PRIORITY",
        "--no-pager",
    ];
    let mut records = JournalRecords::default();
    let r = match run_lines(&journalctl, &args, JOURNAL_DEADLINE, &mut |l| records.record(l)).await {
        Ok(r) => r,
        Err(e) => return Journal::Unavailable(format!("journalctl could not run ({e})")),
    };
    // Whole lines: cut, if at all, after their redaction.
    let mut warnings: Vec<String> = String::from_utf8_lossy(&r.stderr)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-- "))
        .map(str::to_owned)
        .collect();
    let denied = warnings.iter().any(|w| w.contains("insufficient permissions"));
    if r.timed_out {
        return Journal::Unavailable(format!(
            "journalctl did not finish within {} s",
            JOURNAL_DEADLINE.as_secs()
        ));
    }
    // `records` counted the lines dropped for their size too.
    let left_out = records.left_out;
    if records.hidden_after_unknown {
        warnings.push(
            "a record too large for the report was left out; the records after it are hidden up to the end of a key, in case it began one".to_owned(),
        );
    }
    let lines: Vec<String> = records.lines.into_iter().collect();
    // Records were read but none can be shown (too large, not readable):
    // said as such, never as an empty journal.
    if lines.is_empty() && left_out > 0 && !denied {
        return Journal::Read {
            lines,
            left_out,
            warnings,
        };
    }
    if lines.is_empty() {
        return Journal::Unavailable(match (r.status, denied) {
            (_, true) => "permission denied: the journal is not readable by this user; run it with sudo".to_owned(),
            (Some(0), false) if warnings.is_empty() => "no entries of polywan.service in the current boot".to_owned(),
            (Some(0), false) => format!(
                "no entries of polywan.service could be read ({})",
                warnings.first().map_or("", String::as_str)
            ),
            (status, false) => format!(
                "journalctl failed ({}): {}",
                status.map_or("killed".to_owned(), |s| format!("exit status {s}")),
                warnings.first().map_or("", String::as_str)
            ),
        });
    }
    if let Some(s) = r.status.filter(|s| *s != 0) {
        warnings.push(format!("journalctl exited with status {s}"));
    }
    Journal::Read {
        lines,
        left_out,
        warnings,
    }
}

/// The journal's records as they are read: each one rendered as `TIME
/// PRIORITY MESSAGE`; a key's PEM block followed across records before
/// any is left out (the records inside it become its placeholder); the
/// newest kept within [`OUTPUT`].
#[derive(Debug, Default)]
pub struct JournalRecords {
    pub lines: VecDeque<String>,
    bytes: usize,
    /// Older records left out, and records that could not be read or
    /// were too large.
    pub left_out: usize,
    open: bool,
    /// A record too large to be read was left out, so whether a key's
    /// block began in it is unknown: the records after it were hidden up
    /// to a key's end.
    pub hidden_after_unknown: bool,
}

impl JournalRecords {
    /// One record of `journalctl -o json`; `None` for one dropped for its
    /// size.
    pub fn record(&mut self, raw: Option<&[u8]>) {
        let Some(raw) = raw else {
            self.left_out += 1;
            self.open = true;
            self.hidden_after_unknown = true;
            return;
        };
        let Ok(v) = serde_json::from_slice::<Value>(raw) else {
            // Its text still shows a key's delimiters.
            self.left_out += 1;
            self.open = super::redact::pem_open_after(&String::from_utf8_lossy(raw), self.open);
            return;
        };
        let (prefix, message) = entry(&v);
        let text = if self.open {
            format!("{prefix} {}", super::redact::PRIVATE_KEY)
        } else {
            format!("{prefix} {message}")
        };
        self.open = super::redact::pem_open_after(&message, self.open);
        self.bytes += text.len();
        self.lines.push_back(text);
        while self.bytes > OUTPUT {
            let Some(l) = self.lines.pop_front() else { break };
            self.bytes -= l.len();
            self.left_out += 1;
        }
    }
}

/// A journal entry's `TIME PRIORITY` and its message (as text; its control
/// characters are written out after the redaction).
fn entry(v: &Value) -> (String, String) {
    let time = v["__REALTIME_TIMESTAMP"]
        .as_str()
        .and_then(|t| t.parse::<u64>().ok())
        .map(|us| crate::events::rfc3339(std::time::UNIX_EPOCH + Duration::from_micros(us)))
        .unwrap_or_else(|| "?".to_owned());
    let priority = v["PRIORITY"]
        .as_str()
        .and_then(|p| p.parse::<usize>().ok())
        .and_then(|p| PRIORITIES.get(p))
        .copied()
        .unwrap_or("?");
    let message = match &v["MESSAGE"] {
        Value::String(s) => s.clone(),
        // Bytes that are not UTF-8 text.
        Value::Array(a) => {
            let bytes: Vec<u8> = a
                .iter()
                .filter_map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    };
    (format!("{time} {priority}"), message)
}

/// What a netlink dump gave: one line per record, and whether it stopped
/// early (a bound, the deadline, an error).
#[derive(Debug, Default)]
pub struct Dump {
    pub lines: Vec<String>,
    pub stopped: Option<String>,
}

/// The interfaces' names by index, for routes and rules.
async fn link_names() -> BTreeMap<u32, String> {
    let mut names = BTreeMap::new();
    let dump = crate::netlink::dump_each(crate::netlink::Message::Route(msg::link_dump()), DEADLINE, |m| {
        if let crate::netlink::Message::Route(netlink_packet_route::RouteNetlinkMessage::NewLink(l)) = &m
            && let Some(link) = msg::ObservedLink::parse(l)
        {
            names.insert(link.index, link.name.clone());
        }
        std::ops::ControlFlow::Continue(())
    });
    let _ = tokio::time::timeout(DEADLINE, dump).await;
    names
}

/// Every policy rule and the routes of every table but `local`, both
/// families (FR-API-9 (8)).
pub async fn rules_and_routes() -> (Dump, Dump) {
    let names = link_names().await;
    let (mut rules, mut routes) = (Dump::default(), Dump::default());
    for f in Family::ALL {
        let mut n = 0;
        let mut lines = Vec::new();
        let dump = crate::netlink::dump_each(crate::netlink::Message::Route(msg::rule_dump(f)), DEADLINE, |m| {
            if let crate::netlink::Message::Route(netlink_packet_route::RouteNetlinkMessage::NewRule(r)) = &m {
                n += 1;
                if n > RULES {
                    return std::ops::ControlFlow::Break(());
                }
                lines.push(super::render::rule(r));
            }
            std::ops::ControlFlow::Continue(())
        });
        let result = tokio::time::timeout(DEADLINE, dump).await;
        rules.lines.append(&mut lines);
        if let Some(why) = stopped(
            result,
            n > RULES,
            &format!("{f} rules"),
            &format!("at most {RULES} per family"),
            DEADLINE,
        ) {
            rules.stopped.get_or_insert(why);
        }
        let mut n = 0;
        let mut lines = Vec::new();
        let dump = crate::netlink::dump_each(
            crate::netlink::Message::Route(msg::route_dump(f, None)),
            DEADLINE,
            |m| {
                if let crate::netlink::Message::Route(netlink_packet_route::RouteNetlinkMessage::NewRoute(r)) = &m
                    && let Some(o) = msg::ObservedRoute::parse(r)
                    && o.table != LOCAL_TABLE
                {
                    n += 1;
                    if n > ROUTES {
                        return std::ops::ControlFlow::Break(());
                    }
                    lines.push(super::render::route(&o, &names));
                }
                std::ops::ControlFlow::Continue(())
            },
        );
        let result = tokio::time::timeout(DEADLINE, dump).await;
        routes.lines.append(&mut lines);
        if let Some(why) = stopped(
            result,
            n > ROUTES,
            &format!("{f} routes"),
            &format!("at most {ROUTES} per family"),
            DEADLINE,
        ) {
            routes.stopped.get_or_insert(why);
        }
    }
    (rules, routes)
}

/// Why a bounded dump of `what` stopped early, if it did: past its bound
/// (`limit` says it, "at most N"), the deadline, an error, a change while
/// read.
pub(crate) fn stopped(
    result: Result<Result<bool, crate::netlink::KernelError>, tokio::time::error::Elapsed>,
    over: bool,
    what: &str,
    limit: &str,
    deadline: std::time::Duration,
) -> Option<String> {
    match result {
        _ if over => Some(format!("more {what} omitted, count unknown ({limit})")),
        Err(_) => Some(format!(
            "more {what} omitted, count unknown (no answer within {} s)",
            deadline.as_secs()
        )),
        Ok(Err(e)) => Some(format!("the {what} could not be read entirely ({e})")),
        Ok(Ok(true)) => Some(format!("the {what} changed while they were read")),
        Ok(Ok(false)) => None,
    }
}
