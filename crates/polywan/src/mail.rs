//! Email notifications (SPEC.md §8.2, FR-MAIL-1 to FR-MAIL-5): selected
//! events are coalesced over `notify.coalesce` into one message, admitted
//! by a rolling-hour limit with one suppression notice, and submitted one
//! at a time through the trusted sendmail interface
//! (`sendmail -i -f FROM RECIPIENT...`, the message on standard input).
//! A failed submission makes every ordinary message waiting one delayed
//! backlog, retried 1, 5 and 15 min after the first failure, then every
//! 15 min, until the mail system accepts it; an outage's end combines it
//! with the outage's summary (FR-MAIL-3, FR-MAIL-5).
//!
//! What email retains is data, never rendered messages ([`queue`]), built
//! into a message at each attempt ([`body`]) with the configuration of
//! that attempt, and persisted in the state directory ([`persist`]) so
//! that it survives a restart, a watchdog restart and a reboot. The
//! [`notifier`] drives it on the I/O runtime from its own bounded queue of
//! the event bus and from the State's outage decisions ([`Lines`]), so
//! routing never waits (INV-8).
//!
//! Bounds (FR-MAIL-2): the event queue holds 256 events and 1 MiB (the bus
//! enforces both); a batch retains 200 changes and 64 KiB of rendered text,
//! counting the rest; a body holds 128 KiB, an encoded message 512 KiB; at
//! most eight messages wait, with 4 MiB of retained change text; the
//! backlog keeps the most recent changes one body can hold beside the
//! summary ([`body::RESERVE`]); at most [`queue::OUTAGES`] outage records,
//! each with at most [`queue::BACK`] paths back.

pub mod body;
pub mod persist;
pub mod queue;

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tracing::{info, warn};

use crate::config::{Email, Notify};
use crate::events::{Event, Queue};
use crate::metrics::Failures;
use crate::subprocess::{self, Spec};
use queue::{Back, Outcome, Outgoing, Shape, Stamp, When};

/// The email event queue (FR-MAIL-2).
pub const QUEUE: usize = 256;
pub const QUEUE_BYTES: usize = 1 << 20;
/// Retained changes of a batch and their rendered text (FR-MAIL-2).
pub const BATCH_CHANGES: usize = 200;
pub const BATCH_BYTES: usize = 64 << 10;
/// A body before transfer encoding, and a complete encoded message.
pub const BODY_BYTES: usize = 128 << 10;
pub const MESSAGE_BYTES: usize = 512 << 10;
/// Messages awaiting submission, and their retained change text.
pub const WAITING: usize = 8;
pub const WAITING_BYTES: usize = 4 << 20;
/// The submission deadline (FR-MAIL-1).
const DEADLINE: Duration = Duration::from_secs(60);
/// What a stopping daemon spends on the email still waiting.
pub const SHUTDOWN: Duration = Duration::from_secs(10);
/// The longest sleep of the notifier while something is scheduled: due
/// times are on `CLOCK_BOOTTIME`, which tokio's clock does not follow
/// across a suspend, so a retry is never late by more than this after a
/// resume (design note 13 D9).
const MAX_SLEEP: Duration = Duration::from_secs(10);

/// The durations of email: a minute (of the retries, the rolling hour and
/// the 15 minutes across a reboot) and the submission deadline; shorter
/// under the scenarios' test hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub minute: Duration,
    pub deadline: Duration,
}

impl Default for Times {
    fn default() -> Times {
        Times {
            minute: Duration::from_secs(60),
            deadline: DEADLINE,
        }
    }
}

impl Times {
    pub fn hour_ms(&self) -> u64 {
        self.minute_ms() * 60
    }

    pub fn minute_ms(&self) -> u64 {
        u64::try_from(self.minute.as_millis()).unwrap_or(u64::MAX)
    }
}

/// What a message is (its Subject, FR-MAIL-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Notification,
    Suppressed,
    Delayed,
    Summary,
    Test,
}

impl Kind {
    fn subject(self) -> &'static str {
        match self {
            Kind::Notification => "PolyWAN notification",
            Kind::Suppressed => "PolyWAN notifications suppressed",
            Kind::Delayed => "PolyWAN delayed notifications",
            Kind::Summary => "PolyWAN outage summary",
            Kind::Test => "PolyWAN notification test",
        }
    }
}

impl From<Shape> for Kind {
    fn from(s: Shape) -> Kind {
        match s {
            Shape::Notification => Kind::Notification,
            Shape::Suppressed => Kind::Suppressed,
            Shape::Delayed => Kind::Delayed,
            Shape::Summary => Kind::Summary,
        }
    }
}

/// One line of a batch: time, type, uplink and family, message; control
/// characters escaped (a message never adds lines).
pub fn change_line(e: &Event) -> String {
    let mut s = format!("{} {}", e.time, e.kind());
    let family = e.object.family.map(crate::model::Family::key);
    for part in [e.object.uplink.as_deref(), family].into_iter().flatten() {
        s.push(' ');
        s.push_str(part);
    }
    s.push_str(": ");
    s.push_str(&crate::doc::finding::one_line(e.message.as_str().to_owned()));
    s.push('\n');
    s
}

/// The rolling-hour limit of FR-MAIL-2, on `CLOCK_BOOTTIME` milliseconds.
#[derive(Clone, Debug, Default)]
pub struct Admission {
    /// Admission times within the last hour (at most `max_per_hour`).
    admitted: VecDeque<u64>,
    notice: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Admitted (the count of what was suppressed before it is the email
    /// state's, persisted).
    Yes,
    /// Suppressed; `notice`: the suppression notice is due.
    No { notice: bool },
}

impl Admission {
    pub fn admit(&mut self, now: u64, max_per_hour: u32, hour: u64) -> Admit {
        self.expire(now, hour);
        if self.admitted.len() < max_per_hour as usize {
            self.admitted.push_back(now);
            return Admit::Yes;
        }
        let notice = self.notice.is_none_or(|t| now.saturating_sub(t) >= hour);
        if notice {
            self.notice = Some(now);
        }
        Admit::No { notice }
    }

    /// The outage summary: counted once, never suppressed (FR-MAIL-5).
    pub fn force(&mut self, now: u64, hour: u64) {
        self.expire(now, hour);
        self.admitted.push_back(now);
    }

    fn expire(&mut self, now: u64, hour: u64) {
        while self.admitted.front().is_some_and(|t| now.saturating_sub(*t) >= hour) {
            self.admitted.pop_front();
        }
    }
}

/// A message as submitted: what it is, its identity and its body; the
/// addressing follows the configuration of each attempt (FR-MAIL-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub id: String,
    pub date: SystemTime,
    pub body: String,
}

/// A Message-ID: unique by instance and counter, its right side the
/// sender's domain.
pub fn message_id(instance: &str, n: u64, from: &str) -> String {
    let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
    format!("<{n}.{instance}@{domain}>")
}

/// The kernel host name for the Subject, when it qualifies (FR-MAIL-1):
/// at most 63 octets of dot-separated labels of letters, digits and inner
/// hyphens.
pub fn host_suffix(raw: &str) -> Option<&str> {
    let h = raw.trim_end_matches('\n');
    (!h.is_empty() && h.len() <= 63 && h.split('.').all(dns_label)).then_some(h)
}

/// A DNS label of letters, digits and inner hyphens, of 1 to 63 octets (of
/// host names and of mailbox domains, FR-MAIL-1).
pub fn dns_label(l: &str) -> bool {
    (1..=63).contains(&l.len())
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The kernel host name, if it qualifies for the Subject.
pub fn hostname() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    host_suffix(&raw).map(str::to_owned)
}

/// RFC 5322 date in UTC (`Mon, 05 Oct 2026 01:02:03 +0000`).
pub fn rfc5322_date(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = crate::events::civil(days as i64);
    format!(
        "{}, {d:02} {} {y:04} {:02}:{:02}:{:02} +0000",
        DAYS[(days % 7) as usize],
        MONTHS[m as usize - 1],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Standard base64 in lines of 76 characters (RFC 2045).
pub fn base64_lines(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len() * 4 / 3 + data.len() / 57 + 4);
    // 57 input bytes make one line of 76 characters.
    for line in data.chunks(57) {
        for c in line.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out.push('\n');
    }
    out
}

/// `body` cut to at most `max` bytes at a character boundary.
fn truncate_utf8(body: &mut String, max: usize) {
    if body.len() > max {
        body.truncate(crate::doc::text::boundary(body, max));
    }
}

/// The complete message for sendmail's standard input, with Unix line
/// ends (the sendmail interface's convention). No event text enters a
/// header (FR-MAIL-1).
pub fn render(m: &Message, email: &Email, host: Option<&str>) -> Result<Vec<u8>, String> {
    let body: Cow<str> = if m.body.len() > BODY_BYTES {
        const CUT: &str = "\n[truncated]\n";
        let mut body = m.body.clone();
        truncate_utf8(&mut body, BODY_BYTES - CUT.len());
        body += CUT;
        body.into()
    } else {
        m.body.as_str().into()
    };
    let mut s = format!(
        "Date: {}\nMessage-ID: {}\nFrom: {}\nTo: {}\nSubject: {}{}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\nAuto-Submitted: auto-generated\n\n",
        rfc5322_date(m.date),
        m.id,
        email.from,
        // One recipient per line: every header line stays short.
        email.to.join(",\n "),
        m.kind.subject(),
        host.map(|h| format!(" ({h})")).unwrap_or_default(),
    );
    s += &base64_lines(body.as_bytes());
    if s.len() > MESSAGE_BYTES {
        return Err(format!(
            "the message would have {} bytes, more than {MESSAGE_BYTES}",
            s.len()
        ));
    }
    Ok(s.into_bytes())
}

/// The sendmail run of a message (FR-MAIL-1): as root with group 0, the
/// message on standard input, standard output discarded.
pub fn spec(email: &Email, input: Vec<u8>, deadline: Duration) -> Spec {
    let mut args = vec!["-i".to_owned(), "-f".to_owned(), email.from.clone()];
    args.extend(email.to.iter().cloned());
    Spec {
        program: email.sendmail.clone(),
        args,
        env: Vec::new(),
        uid: 0,
        gid: 0,
        input,
        capture_stdout: false,
        supervise_descendants: false,
        input_may_go_unread: false,
        timeout: deadline,
    }
}

/// What the email notifier shares with notification tests: one sendmail
/// submission at a time, tests included (FR-MAIL-3), and the numbers of
/// the instance's Message-IDs.
#[derive(Clone, Debug)]
pub struct Sendmail {
    /// One permit. The semaphore is fair: a test waiting for a running
    /// submission goes before the next due message. Closed once the
    /// notifier ends.
    pub turn: Arc<Semaphore>,
    ids: Arc<AtomicU64>,
}

impl Default for Sendmail {
    fn default() -> Sendmail {
        Sendmail {
            turn: Arc::new(Semaphore::new(1)),
            ids: Arc::default(),
        }
    }
}

impl Sendmail {
    /// The number of the next Message-ID.
    pub fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed) + 1
    }
}

/// How a submission ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    Accepted,
    /// Retried (FR-MAIL-3).
    Failed(String),
    /// No conforming message could be built: reported as a failure and
    /// retried (a reload can repair it).
    Unbuildable(String),
}

/// Submits a message with the configuration it starts with; the
/// executable's trust is checked first (FR-CFG-5).
pub async fn submit(m: &Message, email: &Email, deadline: Duration) -> Submitted {
    match attempt(m, email, deadline).await {
        Err(Before::Unbuildable(e)) => Submitted::Unbuildable(e),
        Err(Before::Untrusted(e)) => Submitted::Failed(e),
        Ok(o) if o.end.success() => Submitted::Accepted,
        Ok(o) => Submitted::Failed(format!("{}, stderr: {}", o.end, o.stderr.escaped())),
    }
}

/// Why an attempt ran no process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Before {
    Unbuildable(String),
    Untrusted(String),
}

impl std::fmt::Display for Before {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Before::Unbuildable(e) | Before::Untrusted(e) => f.write_str(e),
        }
    }
}

/// One run of sendmail for a message, its executable's trust checked first
/// (FR-CFG-5).
pub async fn attempt(m: &Message, email: &Email, deadline: Duration) -> Result<subprocess::Outcome, Before> {
    let input = render(m, email, hostname().as_deref()).map_err(Before::Unbuildable)?;
    let trust = crate::checks::executable(&email.sendmail, "notify.email.sendmail");
    if trust.has_errors() {
        return Err(Before::Untrusted(trust.errors().join("; ")));
    }
    Ok(subprocess::run(&spec(email, input, deadline)).await)
}

/// A notification test's message (FR-MAIL-4), outside the rate limit and
/// the email state; its Message-IDs apart from the ordinary ones'.
pub fn test_message(instance: &str, n: u64, email: &Email) -> Message {
    Message {
        kind: Kind::Test,
        id: message_id(instance, n, &email.from).replacen('<', "<test", 1),
        date: SystemTime::now(),
        body: crate::notifytest::body(hostname().as_deref()),
    }
}

/// An outage's start or end as the State decided it (FR-MAIL-5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    pub id: u64,
    pub start: Stamp,
    pub end: Stamp,
    /// The paths back since the end, in order, during the window after it.
    pub back: Vec<Back>,
}

/// What the State tells the email notifier, outside the droppable event
/// queue (FR-EV-3, FR-MAIL-5): the outage in progress, the latest ended
/// ones (by identifier, merged by the notifier whatever it saw before), the
/// paths not `up`, and the accelerated-retry triggers (FR-MAIL-3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lines {
    pub open: Option<(u64, Stamp)>,
    /// At most [`Lines::ENDED`], the latest last.
    pub ended: Vec<Ended>,
    /// The paths not `up` (`UPLINK FAMILY`).
    pub down: Vec<String>,
    /// Transitions to `up` decided by a passed round, so far.
    pub recovered: u64,
    /// A round passed in this run.
    pub first_pass: bool,
}

impl Lines {
    pub const ENDED: usize = 8;
}

/// What the status shows of email (FR-API-6 `notifications`, FR-MAIL-3,
/// FR-MAIL-5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailStatus {
    /// Delayed messages.
    pub delayed: u64,
    /// Since when submissions fail (system clock, ms), while they do.
    pub failing_since: Option<u64>,
    /// The last write of the email state failed.
    pub not_persisted: bool,
    /// The file found at startup could not be read or decoded.
    pub unreadable: bool,
}

/// What the email state gives the State at startup: the outage recorded
/// before the restart, which stays open (FR-MAIL-5), and the next outage
/// identifier.
#[derive(Clone, Debug, Default)]
pub struct Handoff {
    pub open: Option<(u64, Stamp)>,
    pub next_outage: u64,
    /// The ended outage whose recovery window is still open, so that the
    /// paths back keep joining it across the restart (Codex PK13B-C6).
    pub recovering: Option<Ended>,
    /// When its window closes (`CLOCK_BOOTTIME` of this boot, rebased).
    pub recovering_until: u64,
}

/// The time now on both clocks.
pub fn now() -> When {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    When {
        boot: crate::state::boottime_ms().unwrap_or(0),
        wall,
    }
}

/// The email notifier's state and decisions.
pub struct Mail {
    pub times: Times,
    /// `polywan_notifications_failed_total{channel="email"}`.
    pub failures: Arc<Failures>,
    instance: String,
    pub sendmail: Sendmail,
    pub admission: Admission,
    pub state: queue::State,
    writer: Option<persist::Writer>,
    version: u64,
    status: watch::Sender<MailStatus>,
    last_failed: bool,
    unreadable: bool,
    /// Changed since the last hand-over to the writer.
    dirty: bool,
    /// The writer could not start: nothing is persisted in this run (Fable
    /// PK13B-F3).
    writer_failed: bool,
    /// The paths not `up`, as the State last said.
    down: Vec<String>,
    seen_recovered: u64,
    seen_first_pass: bool,
}

impl Mail {
    /// An empty notifier state, without a writer until [`Mail::load`].
    pub fn new(instance: String, times: Times, failures: Arc<Failures>, sendmail: Sendmail) -> Mail {
        Mail {
            times,
            failures,
            instance,
            sendmail,
            admission: Admission::default(),
            state: queue::State::default(),
            writer: None,
            version: 0,
            status: watch::channel(MailStatus::default()).0,
            last_failed: false,
            unreadable: false,
            dirty: false,
            writer_failed: false,
            down: Vec::new(),
            seen_recovered: 0,
            seen_first_pass: false,
        }
    }

    /// The email state loaded at startup (FR-MAIL-5): resumed on this boot,
    /// its messages discarded when email is not configured (the outage
    /// records kept), persisted by a writer in `dir`.
    pub fn load(
        &mut self,
        loaded: persist::Loaded,
        dir: Option<(&std::path::Path, Option<Arc<crate::state::InstanceLock>>)>,
        boot_id: &str,
        email: bool,
    ) -> Handoff {
        let now = now();
        self.state = match loaded {
            persist::Loaded::Missing => queue::State::new(boot_id),
            persist::Loaded::Found(s) => *s,
            persist::Loaded::Discarded(e) => {
                info!("the email state has another format and was discarded: {e}");
                queue::State::new(boot_id)
            }
            persist::Loaded::Unreadable(e) => {
                warn!("email_state_unreadable: the email state was ignored: {e}");
                self.unreadable = true;
                queue::State::new(boot_id)
            }
        };
        self.state.resume(boot_id, now, self.times.minute_ms());
        if !email {
            let n = self.state.discard();
            if n > 0 {
                info!(
                    discarded = n,
                    "email is not configured: the email state's messages were discarded"
                );
            }
        }
        self.last_failed = self.state.backlog.is_some();
        if let Some((dir, lock)) = dir {
            match persist::Writer::start(dir, lock) {
                Ok(w) => self.writer = Some(w),
                Err(e) => {
                    warn!("email_state_not_persisted: the email state's writer could not start: {e}");
                    self.writer_failed = true;
                }
            }
        }
        self.persist();
        Handoff {
            open: self.state.open_outage().map(|o| (o.id, o.start.clone())),
            next_outage: self.state.next_outage,
            recovering_until: self.state.recovery.as_ref().map_or(0, |r| r.closes.boot),
            recovering: self.state.recovering().and_then(|o| {
                Some(Ended {
                    id: o.id,
                    start: o.start.clone(),
                    end: o.end.clone()?,
                    back: o.back.clone(),
                })
            }),
        }
    }

    /// What the status shows (FR-MAIL-3, FR-MAIL-5).
    pub fn status(&self) -> watch::Receiver<MailStatus> {
        self.status.subscribe()
    }

    /// Hands the state to the writer and publishes the status; returns
    /// the version a submission waits for.
    fn persist(&mut self) -> u64 {
        self.dirty = false;
        self.version += 1;
        if let Some(w) = &self.writer {
            w.submit(self.version, &self.state);
        }
        self.publish();
        self.version
    }

    fn publish(&self) {
        let not_persisted = self
            .writer
            .as_ref()
            .map_or(self.writer_failed, |w| !w.written().borrow().ok);
        let failing = self.last_failed && self.state.backlog.is_some();
        let s = MailStatus {
            delayed: self.state.delayed(),
            failing_since: self
                .state
                .backlog
                .as_ref()
                .filter(|_| failing)
                .map(|b| b.first_failure.wall),
            not_persisted,
            unreadable: self.unreadable,
        };
        self.status.send_if_modified(|old| {
            let changed = *old != s;
            *old = s;
            changed
        });
    }

    fn id_for(&self, email: &Email) -> impl FnOnce(&mut queue::State) -> String + use<> {
        let (instance, from) = (self.instance.clone(), email.from.clone());
        move |s: &mut queue::State| s.new_id(&instance, &from)
    }

    /// A selected event (FR-MAIL-2).
    pub fn add(&mut self, now: When, notify: &Notify, e: &Event) {
        if notify.email.is_none() {
            return;
        }
        let coalesce = notify_coalesce(notify);
        let outage_end = e.kind() == crate::doc::EventType::OutageEnded.as_str();
        self.state.add(now, coalesce, change_line(e), outage_end);
        // Persisted once per turn of the notifier: a burst of events makes
        // one write, not one serialisation each.
        self.dirty = true;
    }

    /// Admits a batch taken at its deadline (or at the stop).
    fn admit(&mut self, now: When, email: &Email, b: queue::Batch) {
        match self.admission.admit(now.boot, email.max_per_hour, self.times.hour_ms()) {
            Admit::Yes => {
                let id = self.id_for(email);
                self.state.admit(now, b, id);
            }
            Admit::No { notice } => {
                info!("email notification suppressed by notify.email.max_per_hour");
                self.state.suppress();
                if notice {
                    let id = self.id_for(email);
                    self.state.notice(now, id);
                }
            }
        }
        self.log_evicted();
    }

    fn log_evicted(&mut self) {
        for evicted in std::mem::take(&mut self.state.evicted) {
            warn!(message_id = %evicted, "email discarded: too many messages waiting");
        }
    }

    /// The work due at `now` that needs no submission turn: the batch at
    /// its deadline, the recovery's composition once no submission runs
    /// (`busy`). Returns whether the state changed.
    fn tick(&mut self, now: When, notify: &Notify, busy: bool) -> bool {
        let Some(email) = &notify.email else { return false };
        let mut changed = false;
        let summaries = selects_summaries(email);
        if self.state.batch.as_ref().is_some_and(|b| b.deadline.boot <= now.boot) {
            if let Some(b) = self.state.take_batch(summaries) {
                self.admit(now, email, b);
            }
            changed = true;
        }
        // A batch held while summaries are no longer composed (a reload
        // changed the selection) and no recovery started: admitted.
        if !summaries
            && self.state.recovery.is_none()
            && let Some(h) = self.state.held.take()
        {
            self.admit(now, email, h);
            changed = true;
        }
        // The window's close is recorded at once (the paths still down
        // then); the composition waits for a running submission.
        if self
            .state
            .recovery
            .as_ref()
            .is_some_and(|r| !r.closed && r.closes.boot <= now.boot)
        {
            self.state.close_window(self.down.clone());
            changed = true;
        }
        if !busy && self.state.recovery.as_ref().is_some_and(|r| r.closed) {
            self.compose(now, email);
            changed = true;
        }
        changed
    }

    fn compose(&mut self, now: When, email: &Email) {
        let id = self.id_for(email);
        if self.state.compose(now, self.down.clone(), id) {
            self.admission.force(now.boot, self.times.hour_ms());
        }
        self.log_evicted();
        info!("email: the outage summary is composed");
    }

    /// The State's outage decisions and triggers (FR-MAIL-3, FR-MAIL-5).
    pub fn lines(&mut self, now: When, notify: &Notify, l: &Lines) {
        let summaries = notify.email.as_ref().is_some_and(selects_summaries);
        let coalesce = notify_coalesce(notify);
        // In identifier order: the ended ones (oldest first), then the open
        // one, so that a record never seen is not taken as retired (Codex
        // PK13B-C3).
        let mut ended: Vec<&Ended> = l.ended.iter().collect();
        ended.sort_by_key(|e| e.id);
        for e in ended {
            let end = When {
                boot: if e.end.boot_id == self.state.boot_id {
                    e.end.boot
                } else {
                    now.boot
                },
                wall: e.end.wall,
            };
            self.state
                .outage_ended(e.id, e.start.clone(), e.end.clone(), end, coalesce, summaries);
            self.state.paths_back(e.id, &e.back);
        }
        if let Some((id, start)) = &l.open {
            self.state.outage_started(*id, start.clone());
        }
        self.down = l.down.clone();
        let minute = self.times.minute_ms();
        if l.recovered > self.seen_recovered {
            self.seen_recovered = l.recovered;
            if self.state.accelerate(now, minute, false) {
                info!("email: a line came back, the delayed notifications are retried now");
            }
        }
        if l.first_pass && !self.seen_first_pass {
            self.seen_first_pass = true;
            if self.state.accelerate(now, minute, true) {
                info!("email: first passed round of this run, the delayed notifications are retried now");
            }
        }
        self.state.retire_outages();
        self.dirty = true;
    }

    /// The message of an outgoing submission, built now (FR-MAIL-1: with
    /// this attempt's configuration).
    fn message(&self, out: &Outgoing, email: &Email) -> Message {
        let host = hostname();
        let ctx = body::Context {
            host: host.as_deref(),
            max_per_hour: email.max_per_hour,
            outages: &self.state.outages,
            first_failure: out.first_failure,
        };
        Message {
            kind: out.shape.into(),
            id: out.id.clone(),
            date: SystemTime::now(),
            body: body::render(out.shape, &out.contents, &ctx),
        }
    }

    /// Logs a submission's end, counts a failure and applies FR-MAIL-3.
    fn finished(&mut self, id: &str, result: Submitted, retry: bool) {
        if result != Submitted::Accepted {
            Failures::add(&self.failures.email);
        }
        let outcome = match result {
            Submitted::Accepted => {
                info!(message_id = %id, "email submitted");
                Outcome::Accepted
            }
            Submitted::Unbuildable(e) => {
                warn!(message_id = %id, error = %e, "email not submitted: no conforming message could be built; it is retried, a reload can repair it");
                Outcome::Failed
            }
            Submitted::Failed(e) => {
                warn!(message_id = %id, error = %e, "email submission failed; it is retried until accepted");
                Outcome::Failed
            }
        };
        self.last_failed = outcome == Outcome::Failed;
        if retry {
            self.state.finished(now(), outcome, self.times.minute_ms());
        }
        self.persist();
    }

    /// The write of `version` ended (successfully or not), or the writer
    /// is gone (a submission never waits for a write that cannot come).
    fn written(&self, version: u64) -> bool {
        self.writer.as_ref().is_none_or(|w| {
            let rx = w.written();
            rx.has_changed().is_err() || rx.borrow().version >= version
        })
    }
}

/// `notify.coalesce` in milliseconds.
pub fn notify_coalesce(notify: &Notify) -> u64 {
    u64::try_from(notify.coalesce.as_millis()).unwrap_or(u64::MAX)
}

/// Whether summaries are composed: `outage_ended` selected (FR-MAIL-5).
fn selects_summaries(email: &Email) -> bool {
    email
        .events
        .iter()
        .any(|t| t == crate::doc::EventType::OutageEnded.as_str())
}

/// The running submission: it gives its Message-ID back with how it ended.
type Running = std::pin::Pin<Box<dyn Future<Output = (String, Submitted)> + Send>>;

/// Submits `m` with the configuration it starts with, holding the sendmail
/// turn until it ends.
fn submission(m: Message, email: Email, deadline: Duration, turn: OwnedSemaphorePermit) -> Running {
    Box::pin(async move {
        let result = submit(&m, &email, deadline).await;
        drop(turn);
        (m.id, result)
    })
}

/// A submission recorded and waiting for its record's write (FR-MAIL-5).
struct Pending {
    out: Outgoing,
    permit: OwnedSemaphorePermit,
    version: u64,
}

async fn sleep(d: Option<Duration>) {
    match d {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending().await,
    }
}

async fn written_changed(w: &mut Option<watch::Receiver<persist::Written>>) {
    match w {
        // A closed channel returns at once: the writer is gone.
        Some(w) => {
            let _ = w.changed().await;
        }
        None => std::future::pending().await,
    }
}

/// Applies the State's decisions; a recovery freezes the backlog's retries,
/// so a snapshot recorded but not started yet is withdrawn (Codex
/// PK13B-C4, C17). Every place that reads the decisions goes through here.
fn take_lines(mail: &mut Mail, notify: &Notify, lines: &mut watch::Receiver<Lines>, pending: &mut Option<Pending>) {
    let l = lines.borrow_and_update().clone();
    mail.lines(now(), notify, &l);
    if mail.state.recovery.is_some() && pending.as_ref().is_some_and(|p| p.out.first_failure.is_some()) {
        *pending = None;
        mail.state.in_flight = None;
        mail.persist();
    }
}

/// The email notifier: `events` from the bus (selected by
/// `notify.email.events`), the notification settings from `config`, the
/// State's outage decisions from `lines`. A stopping daemon sends `stop`
/// the sender of its answer: the batch is closed and what waits is tried
/// once, within [`SHUTDOWN`] (FR-MAIL-3).
pub async fn notifier(
    events: Queue,
    config: watch::Receiver<Arc<Notify>>,
    lines: watch::Receiver<Lines>,
    stop: oneshot::Receiver<oneshot::Sender<()>>,
    mut mail: Mail,
) {
    let turn = Arc::clone(&mail.sendmail.turn);
    let answer = drive(events, config, lines, stop, &mut mail).await;
    // Tests waiting for the turn end; later ones are refused (FR-MAIL-4).
    turn.close();
    if let Some(w) = mail.writer.take() {
        w.finish(mail.version, Duration::from_millis(500)).await;
    }
    if let Some(done) = answer {
        let _ = done.send(());
    }
}

async fn drive(
    mut events: Queue,
    mut config: watch::Receiver<Arc<Notify>>,
    mut lines: watch::Receiver<Lines>,
    mut stop: oneshot::Receiver<oneshot::Sender<()>>,
    mail: &mut Mail,
) -> Option<oneshot::Sender<()>> {
    let mut notify = Arc::clone(&config.borrow_and_update());
    let mut running: Option<Running> = None;
    let mut pending: Option<Pending> = None;
    let mut written = mail.writer.as_ref().map(persist::Writer::written);
    // What the State said before the notifier ran.
    take_lines(mail, &notify, &mut lines, &mut pending);
    loop {
        // The State's decisions already published come before the window's
        // close and any composition (Codex PK13B-C14).
        if lines.has_changed().unwrap_or(false) {
            take_lines(mail, &notify, &mut lines, &mut pending);
        }
        // Events already queued join their batch before any deadline or
        // composition is judged: the batch with `outage_ended`, queued
        // right after the State's decision, always meets its recovery
        // (Codex PK13B-C19).
        while let Some(e) = events.try_recv() {
            mail.add(now(), &notify, &e);
        }
        let t = now();
        let busy = running.is_some() || pending.is_some();
        if mail.tick(t, &notify, busy) || mail.dirty {
            mail.persist();
        }
        let due = !busy && notify.email.is_some() && mail.state.submission_due(t);
        // A due submission waiting for the turn (a notification test holds
        // it) wakes nothing more: the turn's branch takes it.
        let wake = mail
            .state
            .next_wake(busy || due)
            .map(|at| Duration::from_millis(at.saturating_sub(t.boot)).min(MAX_SLEEP));
        let turn = Arc::clone(&mail.sendmail.turn);
        // In this order: an accepted reload applies before any submission
        // that is ready at the same time (FR-MAIL-1), and the stop before
        // anything else.
        tokio::select! {
            biased;
            changed = config.changed() => {
                if changed.is_err() {
                    return None;
                }
                let next = Arc::clone(&config.borrow_and_update());
                if notify.email.is_some() && next.email.is_none() {
                    pending = None;
                    let n = mail.state.discard();
                    if n > 0 {
                        info!(discarded = n, "email removed from the configuration: pending email discarded");
                    }
                    mail.persist();
                }
                notify = next;
            }
            done = &mut stop => {
                let Ok(done) = done else { return None };
                while let Some(e) = events.try_recv() {
                    mail.add(now(), &notify, &e);
                }
                take_lines(mail, &notify, &mut lines, &mut pending);
                flush(mail, &notify, running.take(), pending.take()).await;
                return Some(done);
            }
            // The State's decisions before any submission that is ready at
            // the same time: a recovery freezes the backlog's retries, and a
            // snapshot recorded but not started yet is withdrawn (Codex
            // PK13B-C4).
            changed = lines.changed() => {
                if changed.is_err() {
                    return None;
                }
                take_lines(mail, &notify, &mut lines, &mut pending);
            }
            (id, result) = async { running.as_mut().expect("polled while running").await }, if running.is_some() => {
                running = None;
                // A retry needs email still configured (FR-MAIL-1).
                let retry = notify.email.is_some();
                mail.finished(&id, result, retry);
            }
            // Every write's outcome: the status follows it (a failed write
            // shows at once), and a recorded submission starts after its
            // record's write. A gone writer stops this branch.
            () = written_changed(&mut written), if written.is_some() || pending.is_some() => {
                if written.as_ref().is_some_and(|w| w.has_changed().is_err()) {
                    written = None;
                }
                mail.publish();
                if let Some(p) = pending.take_if(|p| mail.written(p.version)) {
                    match &notify.email {
                        Some(email) => {
                            let m = mail.message(&p.out, email);
                            running = Some(submission(m, email.clone(), mail.times.deadline, p.permit));
                        }
                        None => mail.state.in_flight = None,
                    }
                }
            }
            // The message is taken once the turn is held: one that a reload
            // discards meanwhile is not submitted.
            permit = turn.acquire_owned(), if due => {
                let Ok(permit) = permit else { return None };
                if let Some(email) = &notify.email {
                    let id = mail.id_for(email);
                    if let Some(out) = mail.state.start(now(), id) {
                        let version = mail.persist();
                        let p = Pending { out, permit, version };
                        if mail.written(version) {
                            let m = mail.message(&p.out, email);
                            running = Some(submission(m, email.clone(), mail.times.deadline, p.permit));
                        } else {
                            pending = Some(p);
                        }
                    }
                }
            }
            () = sleep(wake) => {}
            Some(e) = events.recv() => mail.add(now(), &notify, &e),
            else => return None,
        }
    }
}

/// The last submissions of a stopping daemon, within [`SHUTDOWN`]
/// (FR-MAIL-3): the open batch is closed, a recovery composes its summary
/// now, the running submission finishes (also after a reload removed
/// email: it finishes with the configuration it started with), then the
/// backlog is submitted once as one snapshot, whether or not its retry is
/// due, or else each waiting message that is due, once, until one fails
/// (its message and the others then delayed). Each takes the turn: a
/// running notification test ends first. What remains, retries included,
/// stays in the persisted state.
async fn flush(mail: &mut Mail, notify: &Notify, running: Option<Running>, pending: Option<Pending>) {
    let work = async {
        if let Some(email) = &notify.email {
            let t = now();
            if let Some(b) = mail.state.take_batch(selects_summaries(email)) {
                mail.admit(t, email, b);
            }
        }
        // A submission recorded, not started: it starts once its record's
        // write ended (Codex PK13B-C1).
        let running = match (running, pending, &notify.email) {
            (Some(r), _, _) => Some(r),
            (None, Some(p), Some(email)) => {
                let mut w = mail.writer.as_ref().map(persist::Writer::written);
                while !mail.written(p.version) {
                    written_changed(&mut w).await;
                }
                let m = mail.message(&p.out, email);
                Some(submission(m, email.clone(), mail.times.deadline, p.permit))
            }
            _ => None,
        };
        if let Some(f) = running {
            let (id, r) = f.await;
            mail.finished(&id, r, notify.email.is_some());
        }
        let Some(email) = &notify.email else { return };
        if mail.state.recovery.is_some() {
            mail.compose(now(), email);
        }
        if let Some(bl) = &mut mail.state.backlog {
            bl.due = now();
        }
        loop {
            let t = now();
            if !mail.state.submission_due(t) {
                break;
            }
            let Ok(permit) = Arc::clone(&mail.sendmail.turn).acquire_owned().await else {
                return;
            };
            let id = mail.id_for(email);
            let Some(out) = mail.state.start(t, id) else { break };
            let backlog = out.first_failure.is_some();
            let version = mail.persist();
            let mut w = mail.writer.as_ref().map(persist::Writer::written);
            while !mail.written(version) {
                written_changed(&mut w).await;
            }
            let m = mail.message(&out, email);
            // A test tells this attempt from an ordinary retry still
            // running at the stop (AS-85); test builds only, so that the
            // release's log is unchanged.
            #[cfg(feature = "test-hooks")]
            tracing::debug!(
                "the shutdown flush submits {}",
                if backlog { "the backlog" } else { "a waiting message" }
            );
            let (id, r) = submission(m, email.clone(), mail.times.deadline, permit).await;
            let failed = !matches!(r, Submitted::Accepted);
            mail.finished(&id, r, true);
            // No further attempt in this flush after a failure, nor after
            // the backlog's one snapshot.
            if failed || backlog {
                break;
            }
        }
    };
    if tokio::time::timeout(SHUTDOWN - Duration::from_millis(500), work)
        .await
        .is_err()
    {
        warn!("email still waiting at shutdown stays in the email state for the next start");
    }
    mail.persist();
}

#[cfg(test)]
mod tests;
