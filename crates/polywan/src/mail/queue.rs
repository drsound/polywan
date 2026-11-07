//! The email state (SPEC.md FR-MAIL-2, FR-MAIL-3, FR-MAIL-5; design note 13
//! D8, Codex PK13-D8 to D12): what email retains, as data, never as
//! rendered messages, so that it can be combined, bounded, persisted and
//! rebuilt with the configuration of each attempt.
//!
//! - An open **batch** of retained changes (FR-MAIL-2's 200 changes and
//!   64 KiB, the rest counted), and the batch that carries `outage_ended`,
//!   **held** for the outage's recovery instead of being admitted.
//! - **Waiting** messages, admitted and not yet failed (at most eight, 4 MiB
//!   of retained text, the oldest evicted).
//! - The **backlog**: after an ordinary submission fails, every ordinary
//!   message waiting then and every one admitted later is one delayed
//!   message, retried 1, 5 and 15 min after the first failure, then every
//!   15 min, until accepted (FR-MAIL-3). Each attempt sends a **snapshot**
//!   of it, recorded before it starts; acceptance removes exactly what the
//!   snapshot held (changes by sequence number, counts by value).
//! - **Outage records** (start, end, the paths back, the paths still down
//!   when the recovery's window closed), from the State's decisions, and
//!   the pending **recovery**, which freezes the backlog's retries until
//!   the window after the end closes and then combines the backlog and the
//!   held batch into the summary (FR-MAIL-5).
//!
//! Times are milliseconds: `boot` on `CLOCK_BOOTTIME` (intervals within a
//! boot), `wall` on the system clock (what messages show, and the
//! translation across a reboot). Everything here is pure: the notifier
//! gives the time, the configuration and the outcomes.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use super::{BATCH_BYTES, BATCH_CHANGES, BODY_BYTES, WAITING, WAITING_BYTES};

/// The time of a decision on both clocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct When {
    pub boot: u64,
    pub wall: u64,
}

/// One retained change: its rendered line (time, type, object, message),
/// the sequence number that orders it and identifies it in a snapshot, and
/// the number of the message it was admitted in (so that a message whose
/// every change the bounds dropped is counted as left out).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub seq: u64,
    pub msg: u64,
    pub line: String,
}

/// The open batch (FR-MAIL-2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    pub changes: Vec<Change>,
    pub bytes: usize,
    /// Changes beyond the batch's bounds.
    pub omitted: u64,
    /// When the coalescing window closes.
    pub deadline: When,
    /// It holds `outage_ended`: kept for the recovery (FR-MAIL-5).
    pub outage_end: bool,
}

impl Batch {
    fn new(deadline: When) -> Batch {
        Batch {
            deadline,
            ..Batch::default()
        }
    }

    /// Retains the change within the batch's bounds, or counts it.
    fn add(&mut self, c: Change) {
        if self.changes.len() < BATCH_CHANGES && self.bytes + c.line.len() <= BATCH_BYTES {
            self.bytes += c.line.len();
            self.changes.push(c);
        } else {
            self.omitted += 1;
        }
    }
}

/// What a message is: its Subject and layout (FR-MAIL-1, FR-MAIL-3,
/// FR-MAIL-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    /// `PolyWAN notification`.
    Notification,
    /// `PolyWAN notifications suppressed`.
    Suppressed,
    /// `PolyWAN outage summary`, also when delayed.
    Summary,
    /// `PolyWAN delayed notifications`.
    Delayed,
}

/// A message's contents: retained changes, oldest first, and what it
/// reports beside them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contents {
    pub changes: VecDeque<Change>,
    /// Changes left out: beyond a batch's bounds, or dropped by the
    /// waiting messages' or the body's bounds.
    pub omitted: u64,
    /// Ordinary messages it represents (one, or those a backlog combined).
    pub messages: u64,
    /// Represented messages whose every change was dropped.
    pub messages_omitted: u64,
    /// Notifications suppressed by `max_per_hour` that it reports.
    pub suppressed: u64,
    /// It carries a suppression notice (the limit reached).
    pub notice: bool,
    /// The outage records it reports, the latest first.
    pub outages: Vec<u64>,
    /// Outage records dropped by the bounds or never received.
    pub outages_omitted: u64,
}

impl Contents {
    pub fn bytes(&self) -> usize {
        self.changes.iter().map(|c| c.line.len()).sum()
    }

    fn is_empty(&self) -> bool {
        self.changes.is_empty()
            && self.omitted == 0
            && self.messages_omitted == 0
            && self.suppressed == 0
            && !self.notice
            && self.outages.is_empty()
            && self.outages_omitted == 0
    }

    /// Adds `other`'s contents, the changes kept in sequence order (a held
    /// batch can be older than changes admitted since, Codex PK13B-C5).
    fn absorb(&mut self, other: Contents) {
        self.changes.extend(other.changes);
        self.changes.make_contiguous().sort_by_key(|c| c.seq);
        self.omitted += other.omitted;
        self.messages += other.messages;
        self.messages_omitted += other.messages_omitted;
        self.suppressed += other.suppressed;
        self.notice |= other.notice;
        // The latest outage first.
        let mut outages = other.outages;
        outages.extend(
            self.outages
                .iter()
                .copied()
                .filter(|id| !outages.contains(id))
                .collect::<Vec<_>>(),
        );
        self.outages = outages;
        self.outages_omitted += other.outages_omitted;
    }

    /// Drops the oldest change, counting it, and the message it was the
    /// last change of. `keep`: while a snapshot of these contents is being
    /// submitted, its changes (up to this sequence number) stay, so that the
    /// persisted state always holds the message in progress (Codex
    /// PK13B-C2): the oldest change admitted after it goes instead.
    fn drop_oldest(&mut self, keep: Option<u64>) -> bool {
        let i = match keep {
            Some(max) => match self.changes.iter().position(|c| c.seq > max) {
                Some(i) => i,
                None => return false,
            },
            None if self.changes.is_empty() => return false,
            None => 0,
        };
        let Some(c) = self.changes.remove(i) else { return false };
        let gone = !self.changes.iter().any(|o| o.msg == c.msg);
        self.omitted += 1;
        self.messages_omitted += u64::from(gone);
        true
    }

    /// A digest of what it holds: the same contents keep their Message-ID
    /// from one attempt to the next (FR-MAIL-3).
    pub fn digest(&self, shape: Shape) -> u64 {
        // FNV-1a over the identities and the counts: stable across runs.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut eat = |n: u64| {
            for b in n.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        };
        eat(u64::from(shape == Shape::Summary));
        eat(self.changes.len() as u64);
        for c in &self.changes {
            eat(c.seq);
        }
        for n in [
            self.omitted,
            self.messages_omitted,
            self.suppressed,
            u64::from(self.notice),
            self.outages_omitted,
        ] {
            eat(n);
        }
        eat(self.outages.len() as u64);
        for id in &self.outages {
            eat(*id);
        }
        h
    }
}

/// A message waiting for its first submission: admitted, not yet failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub shape: Shape,
    pub id: String,
    pub contents: Contents,
    pub due: When,
}

/// The backlog (FR-MAIL-3): one delayed message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backlog {
    /// `Delayed`, or `Summary` once it carries an outage's summary.
    pub shape: Shape,
    pub contents: Contents,
    pub first_failure: When,
    /// Failing time before this boot's zero, when the first failure is
    /// older than the boot (Codex PK13B-C10): the schedule's phase.
    #[serde(default)]
    pub age_base: u64,
    /// Failed attempts so far.
    pub attempts: u32,
    pub due: When,
    /// The Message-ID and digest of the previous attempt.
    pub last_id: String,
    pub last_digest: u64,
    /// The last accelerated retry (at most one a minute).
    pub accelerated: Option<When>,
}

/// What the running ordinary submission holds, recorded before it starts
/// (FR-MAIL-5): at startup it is queued again with its Message-ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlight {
    pub id: String,
    /// The backlog's snapshot, or a waiting message (by `id`).
    pub backlog: bool,
    pub digest: u64,
    /// Its changes are those of the backlog up to this sequence number.
    pub max_seq: u64,
    pub omitted: u64,
    pub messages: u64,
    pub messages_omitted: u64,
    pub suppressed: u64,
    pub notice: bool,
    pub outages: Vec<u64>,
    pub outages_omitted: u64,
}

/// A time of an outage, with what FR-MAIL-5 needs to judge a duration
/// across a reboot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub wall: u64,
    pub boot: u64,
    pub boot_id: String,
    /// The kernel's clock synchronisation then (`None`: unknown).
    pub synced: Option<bool>,
}

/// A path that came back, and when (by the system clock).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Back {
    pub path: String,
    pub wall: u64,
}

/// An outage record (FR-MAIL-5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outage {
    pub id: u64,
    pub start: Stamp,
    pub end: Option<Stamp>,
    /// The paths back, in order, until the recovery's window closed.
    pub back: Vec<Back>,
    /// The paths still down when the window closed.
    pub down: Vec<String>,
    /// Its summary was composed (or none will be: `outage_ended` not
    /// selected); retired once no message refers to it.
    pub reported: bool,
}

/// The recovery of the latest outage (FR-MAIL-5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovery {
    pub outage: u64,
    /// The coalescing window after the end closes.
    pub closes: When,
    /// The window closed: the paths back and still down are recorded; the
    /// summary waits only for a running submission (Codex PK13B-C6).
    #[serde(default)]
    pub closed: bool,
}

/// How many outage records are kept: beyond, the oldest unreferenced
/// ones are dropped and counted.
pub const OUTAGES: usize = 32;
/// The paths back kept per outage.
pub const BACK: usize = 64;

/// The persisted email state (FR-MAIL-5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// The boot its `boot` times belong to.
    pub boot_id: String,
    pub next_seq: u64,
    pub next_msg: u64,
    pub next_id: u64,
    pub batch: Option<Batch>,
    pub held: Option<Batch>,
    pub waiting: VecDeque<Message>,
    pub backlog: Option<Backlog>,
    pub in_flight: Option<InFlight>,
    pub outages: Vec<Outage>,
    pub recovery: Option<Recovery>,
    /// Outage identifiers below this one are known.
    pub next_outage: u64,
    /// Outage records dropped by the bounds or never received, to report.
    pub outages_omitted: u64,
    /// Notifications suppressed by `max_per_hour` since the last admitted
    /// message, which reports them (FR-MAIL-2; persisted, Codex PK13B-C8).
    #[serde(default)]
    pub suppressed: u64,
    /// Message-IDs evicted by the bounds since the notifier last logged
    /// them (not persisted).
    #[serde(skip)]
    pub evicted: Vec<String>,
}

/// The retry points after the first failure, in minutes (FR-MAIL-3).
pub fn retry_point(k: u32) -> u64 {
    match k {
        0 => 1,
        1 => 5,
        n => 15 * u64::from(n - 1),
    }
}

/// What a submission's outcome is for the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    /// Failed, or no conforming message could be built (FR-MAIL-2: a
    /// notification failure, retried: a reload can repair it, Codex
    /// PK13B-C7).
    Failed,
}

/// What a message to submit is: its identity and its contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub shape: Shape,
    pub id: String,
    pub contents: Contents,
    /// For a backlog: since when submissions fail.
    pub first_failure: Option<When>,
}

impl State {
    pub fn new(boot_id: &str) -> State {
        State {
            boot_id: boot_id.to_owned(),
            ..State::default()
        }
    }

    /// The Message-ID of the next new message.
    pub fn new_id(&mut self, instance: &str, from: &str) -> String {
        self.next_id += 1;
        super::message_id(instance, self.next_id, from)
    }

    /// A selected event's line, into the open batch or a new one closing
    /// `coalesce_ms` from now. `outage_end`: the event is `outage_ended`.
    pub fn add(&mut self, now: When, coalesce_ms: u64, line: String, outage_end: bool) {
        self.next_seq += 1;
        let c = Change {
            seq: self.next_seq,
            msg: 0,
            line,
        };
        let deadline = When {
            boot: now.boot + coalesce_ms,
            wall: now.wall + coalesce_ms,
        };
        let b = self.batch.get_or_insert_with(|| Batch::new(deadline));
        b.add(c);
        b.outage_end |= outage_end;
    }

    /// Takes the open batch at its deadline: the batch that carries
    /// `outage_ended` is held for the recovery when summaries are composed
    /// (`summaries`), also before the State's decision is read (the event
    /// and the decision come by two channels, Codex PK13B-C21); any other
    /// is returned for admission.
    pub fn take_batch(&mut self, summaries: bool) -> Option<Batch> {
        let b = self.batch.take()?;
        if b.outage_end && (summaries || self.recovery.is_some()) {
            self.hold(b);
            return None;
        }
        Some(b)
    }

    /// Keeps `b` for the recovery, within one batch's bounds (Codex
    /// PK13B-C5).
    fn hold(&mut self, b: Batch) {
        match &mut self.held {
            Some(h) => {
                h.omitted += b.omitted;
                for c in b.changes {
                    h.add(c);
                }
            }
            None => self.held = Some(b),
        }
    }

    /// An admitted batch: a new message, or its changes join the backlog
    /// (FR-MAIL-3), with the notifications suppressed before it.
    pub fn admit(&mut self, now: When, b: Batch, id: impl FnOnce(&mut State) -> String) {
        let suppressed = std::mem::take(&mut self.suppressed);
        let contents = self.contents_of(b, suppressed);
        self.enqueue(now, Shape::Notification, contents, id);
    }

    /// A notification suppressed by `max_per_hour`: counted for the next
    /// admitted message, or at once by the backlog (FR-MAIL-3: its count
    /// joins it).
    pub fn suppress(&mut self) {
        match &mut self.backlog {
            Some(bl) => bl.contents.suppressed += 1,
            None => self.suppressed += 1,
        }
    }

    /// A suppression notice (FR-MAIL-2): a message, or the backlog's.
    pub fn notice(&mut self, now: When, id: impl FnOnce(&mut State) -> String) {
        let contents = Contents {
            notice: true,
            messages: 1,
            ..Contents::default()
        };
        self.enqueue(now, Shape::Suppressed, contents, id);
    }

    fn contents_of(&mut self, b: Batch, suppressed: u64) -> Contents {
        self.next_msg += 1;
        let msg = self.next_msg;
        Contents {
            changes: b.changes.into_iter().map(|c| Change { msg, ..c }).collect(),
            omitted: b.omitted,
            messages: 1,
            suppressed,
            ..Contents::default()
        }
    }

    fn enqueue(&mut self, now: When, shape: Shape, contents: Contents, id: impl FnOnce(&mut State) -> String) {
        if let Some(bl) = &mut self.backlog {
            bl.contents.absorb(contents);
            self.bound_backlog();
            return;
        }
        let id = id(self);
        self.waiting.push_back(Message {
            shape,
            id,
            contents,
            due: now,
        });
        self.bound_waiting();
    }

    /// FR-MAIL-2's bounds of the waiting messages: the oldest evicted
    /// (never the running one: it is the submission's, apart from this
    /// queue), their Message-IDs kept in `evicted` for the log.
    fn bound_waiting(&mut self) {
        let running = self.in_flight.as_ref().filter(|f| !f.backlog).map(|f| f.id.clone());
        let over = |s: &State| {
            s.waiting.len() > WAITING || s.waiting.iter().map(|m| m.contents.bytes()).sum::<usize>() > WAITING_BYTES
        };
        while over(self) {
            let Some(i) = self.waiting.iter().position(|m| Some(&m.id) != running.as_ref()) else {
                break;
            };
            if let Some(m) = self.waiting.remove(i) {
                self.evicted.push(m.id);
            }
        }
    }

    /// The backlog keeps the most recent changes that one body can hold
    /// (FR-MAIL-3: within the waiting messages' bounds and a snapshot
    /// within the body limit), the oldest dropped and counted.
    fn bound_backlog(&mut self) {
        let Some(bl) = &mut self.backlog else { return };
        let budget = BODY_BYTES - super::body::RESERVE;
        let keep = self.in_flight.as_ref().filter(|f| f.backlog).map(|f| f.max_seq);
        while bl.contents.bytes() > budget {
            if !bl.contents.drop_oldest(keep) {
                break;
            }
        }
    }

    /// The next time something is due: a waiting message, the backlog
    /// (unless a recovery freezes it), the recovery's composition, the
    /// open batch's deadline. Nothing while a submission runs, except the
    /// batch and the recovery's window (`running`).
    pub fn next_wake(&self, running: bool) -> Option<u64> {
        let batch = self.batch.as_ref().map(|b| b.deadline.boot);
        // A closed window composes once the running submission ends: that
        // ending wakes the notifier.
        let recovery = self
            .recovery
            .as_ref()
            .filter(|r| !r.closed || !running)
            .map(|r| r.closes.boot);
        let submissions = (!running)
            .then(|| {
                let backlog = self
                    .backlog
                    .as_ref()
                    .filter(|_| self.recovery.is_none())
                    .map(|b| b.due.boot);
                self.waiting.iter().map(|m| m.due.boot).chain(backlog).min()
            })
            .flatten();
        [batch, recovery, submissions].into_iter().flatten().min()
    }

    /// Whether a submission is due at `now` (none runs): a waiting
    /// message, or the backlog while no recovery freezes it.
    pub fn submission_due(&self, now: When) -> bool {
        self.in_flight.is_none()
            && (self.waiting.iter().any(|m| m.due.boot <= now.boot)
                || self.recovery.is_none() && self.backlog.as_ref().is_some_and(|b| b.due.boot <= now.boot))
    }

    /// The next submission due at `now`, recorded as in flight: a waiting
    /// message, oldest first, else the backlog's snapshot (not while a
    /// recovery freezes it). The snapshot is cut to the body's bounds
    /// first, the oldest changes dropped and counted; it keeps the previous
    /// attempt's Message-ID when its contents did not change.
    pub fn start(&mut self, now: When, id: impl FnOnce(&mut State) -> String) -> Option<Outgoing> {
        if self.in_flight.is_some() {
            return None;
        }
        if let Some(m) = self
            .waiting
            .iter()
            .filter(|m| m.due.boot <= now.boot)
            .min_by_key(|m| m.due.boot)
        {
            let c = &m.contents;
            self.in_flight = Some(InFlight {
                id: m.id.clone(),
                backlog: false,
                digest: c.digest(m.shape),
                max_seq: c.changes.iter().map(|c| c.seq).max().unwrap_or(0),
                omitted: c.omitted,
                messages: c.messages,
                messages_omitted: c.messages_omitted,
                suppressed: c.suppressed,
                notice: c.notice,
                outages: c.outages.clone(),
                outages_omitted: c.outages_omitted,
            });
            return Some(Outgoing {
                shape: m.shape,
                id: m.id.clone(),
                contents: m.contents.clone(),
                first_failure: None,
            });
        }
        if self.recovery.is_some() || !self.backlog.as_ref().is_some_and(|b| b.due.boot <= now.boot) {
            return None;
        }
        self.bound_backlog();
        let (digest, changed) = {
            let bl = self.backlog.as_ref().expect("checked above");
            let d = bl.contents.digest(bl.shape);
            (d, d != bl.last_digest)
        };
        let new_id = changed.then(|| id(self));
        let bl = self.backlog.as_mut().expect("checked above");
        if let Some(id) = new_id {
            bl.last_id = id;
            bl.last_digest = digest;
        }
        let c = &bl.contents;
        self.in_flight = Some(InFlight {
            id: bl.last_id.clone(),
            backlog: true,
            digest,
            max_seq: c.changes.iter().map(|c| c.seq).max().unwrap_or(0),
            omitted: c.omitted,
            messages: c.messages,
            messages_omitted: c.messages_omitted,
            suppressed: c.suppressed,
            notice: c.notice,
            outages: c.outages.clone(),
            outages_omitted: c.outages_omitted,
        });
        Some(Outgoing {
            shape: bl.shape,
            id: bl.last_id.clone(),
            contents: bl.contents.clone(),
            first_failure: Some(bl.first_failure),
        })
    }

    /// The running submission ended (FR-MAIL-3). `minute_ms`: the length
    /// of a minute (shorter under the scenarios' test hook).
    pub fn finished(&mut self, now: When, outcome: Outcome, minute_ms: u64) {
        let Some(f) = self.in_flight.take() else { return };
        match (f.backlog, outcome) {
            (false, Outcome::Accepted) => {
                self.waiting.retain(|m| m.id != f.id);
            }
            (false, Outcome::Failed) => {
                // Every ordinary message waiting now is delayed: one
                // backlog, the failed one first (it was the oldest due).
                let mut all: Vec<Message> = self.waiting.drain(..).collect();
                if let Some(i) = all.iter().position(|m| m.id == f.id) {
                    let m = all.remove(i);
                    all.insert(0, m);
                }
                let first = all.first().map(|m| m.id.clone()).unwrap_or_default();
                let mut contents = Contents::default();
                let mut summary = false;
                for m in all {
                    summary |= m.shape == Shape::Summary;
                    contents.absorb(m.contents);
                }
                match &mut self.backlog {
                    Some(bl) => {
                        bl.contents.absorb(contents);
                        if summary {
                            bl.shape = Shape::Summary;
                        }
                    }
                    None => {
                        self.backlog = Some(Backlog {
                            shape: if summary { Shape::Summary } else { Shape::Delayed },
                            contents,
                            first_failure: now,
                            age_base: 0,
                            attempts: 1,
                            due: now,
                            // A backlog of the failed message alone keeps
                            // its Message-ID (its contents are the same).
                            last_id: first,
                            last_digest: f.digest,
                            accelerated: None,
                        });
                    }
                }
                self.schedule(now, minute_ms);
                self.bound_backlog();
            }
            (true, Outcome::Accepted) => {
                let Some(bl) = &mut self.backlog else { return };
                let c = &mut bl.contents;
                c.changes.retain(|ch| ch.seq > f.max_seq);
                c.omitted = c.omitted.saturating_sub(f.omitted);
                c.messages = c.messages.saturating_sub(f.messages);
                c.messages_omitted = c.messages_omitted.saturating_sub(f.messages_omitted);
                c.suppressed = c.suppressed.saturating_sub(f.suppressed);
                c.notice &= !f.notice;
                c.outages.retain(|id| !f.outages.contains(id));
                c.outages_omitted = c.outages_omitted.saturating_sub(f.outages_omitted);
                if c.is_empty() {
                    self.backlog = None;
                } else {
                    // Admitted while it ran: the mail system accepts again,
                    // so at once, as a new message would be.
                    bl.due = now;
                    if c.outages.is_empty() {
                        bl.shape = Shape::Delayed;
                    }
                }
            }
            (true, Outcome::Failed) => {
                if let Some(bl) = &mut self.backlog {
                    bl.attempts += 1;
                }
                self.schedule(now, minute_ms);
                // What arrived while it ran, now within the bounds.
                self.bound_backlog();
            }
        }
        self.retire_outages();
    }

    /// The backlog's next retry: the first retry point after its first
    /// failure that is still ahead (FR-MAIL-3: an accelerated retry or a
    /// restart never resets the schedule).
    fn schedule(&mut self, now: When, minute_ms: u64) {
        let Some(bl) = &mut self.backlog else { return };
        let since = now.boot.saturating_sub(bl.first_failure.boot) + bl.age_base;
        let mut k = 0;
        while retry_point(k) * minute_ms <= since {
            k += 1;
        }
        let delay = retry_point(k) * minute_ms - since;
        bl.due = When {
            boot: now.boot + delay,
            wall: now.wall + delay,
        };
    }

    /// A line came back (FR-MAIL-3): the backlog's next retry at once, at
    /// most once a minute, never during a recovery (the composition takes
    /// its place). `first_pass`: the run's first passed round, which is not
    /// limited.
    pub fn accelerate(&mut self, now: When, minute_ms: u64, first_pass: bool) -> bool {
        if self.recovery.is_some() {
            return false;
        }
        let Some(bl) = &mut self.backlog else { return false };
        if !first_pass && bl.accelerated.is_some_and(|a| now.boot < a.boot + minute_ms) {
            return false;
        }
        if bl.due.boot <= now.boot {
            return false;
        }
        bl.accelerated = Some(now);
        bl.due = now;
        true
    }

    /// An outage that started (FR-MAIL-5), recorded once.
    pub fn outage_started(&mut self, id: u64, start: Stamp) {
        if id < self.next_outage {
            return;
        }
        // Identifiers never received: records lost on the way.
        self.outages_omitted += id - self.next_outage;
        self.next_outage = id + 1;
        self.outages.push(Outage {
            id,
            start,
            end: None,
            back: Vec::new(),
            down: Vec::new(),
            reported: false,
        });
        self.bound_outages();
    }

    /// An outage's end: its recovery starts, unless no summary is composed
    /// (`summaries` false: `outage_ended` not selected). Returns whether a
    /// recovery started.
    pub fn outage_ended(
        &mut self,
        id: u64,
        start: Stamp,
        end: Stamp,
        now: When,
        coalesce_ms: u64,
        summaries: bool,
    ) -> bool {
        if !self.outages.iter().any(|o| o.id == id) {
            if id < self.next_outage {
                // Ended and already retired.
                return false;
            }
            self.outage_started(id, start);
        }
        let Some(o) = self.outages.iter_mut().find(|o| o.id == id) else {
            return false;
        };
        if o.end.is_some() {
            return false;
        }
        o.end = Some(end);
        if !summaries {
            o.reported = true;
            self.retire_outages();
            return false;
        }
        self.recovery = Some(Recovery {
            outage: id,
            closes: When {
                boot: now.boot + coalesce_ms,
                wall: now.wall + coalesce_ms,
            },
            closed: false,
        });
        true
    }

    /// The paths back during the recovery's window, as the State decided
    /// them (in order, each once).
    pub fn paths_back(&mut self, id: u64, back: &[Back]) {
        if self.recovery.as_ref().is_none_or(|r| r.outage != id || r.closed) {
            return;
        }
        let Some(o) = self.outages.iter_mut().find(|o| o.id == id) else {
            return;
        };
        for b in back {
            if o.back.len() < BACK && !o.back.iter().any(|x| x.path == b.path) {
                o.back.push(b.clone());
            }
        }
    }

    /// The recovery's window closed: the paths still down then are
    /// recorded, and no later path back joins (Codex PK13B-C6); the
    /// composition may wait for a running submission.
    pub fn close_window(&mut self, down: Vec<String>) {
        let Some(r) = self.recovery.as_mut().filter(|r| !r.closed) else {
            return;
        };
        r.closed = true;
        let id = r.outage;
        if let Some(o) = self.outages.iter_mut().find(|o| o.id == id) {
            o.down = down;
        }
    }

    /// The recovery's window closed and no submission runs: the backlog
    /// and the held batch become one `PolyWAN outage summary`, due at once
    /// (FR-MAIL-5). `down`: the paths still down. Returns whether a new
    /// message was admitted (counted once by `max_per_hour`, never
    /// suppressed).
    pub fn compose(&mut self, now: When, down: Vec<String>, id: impl FnOnce(&mut State) -> String) -> bool {
        self.close_window(down);
        let Some(_) = self.recovery.take() else { return false };
        // Every ended outage not yet reported, the latest first.
        let mut ids: Vec<u64> = self
            .outages
            .iter_mut()
            .filter(|o| o.end.is_some() && !o.reported)
            .map(|o| {
                o.reported = true;
                o.id
            })
            .collect();
        ids.sort_by_key(|id| std::cmp::Reverse(*id));
        // The open batch that carries `outage_ended` (opened by it, so
        // closing a little after the window) belongs to the summary too.
        if self.batch.as_ref().is_some_and(|b| b.outage_end)
            && let Some(b) = self.batch.take()
        {
            self.hold(b);
        }
        let held = self.held.take().unwrap_or_default();
        let mut contents = self.contents_of(held, 0);
        contents.outages = ids;
        contents.outages_omitted = std::mem::take(&mut self.outages_omitted);
        let fresh = self.backlog.is_none();
        match &mut self.backlog {
            Some(bl) => {
                bl.contents.absorb(contents);
                bl.shape = Shape::Summary;
                bl.due = now;
                self.bound_backlog();
            }
            None => {
                let id = id(self);
                self.waiting.push_back(Message {
                    shape: Shape::Summary,
                    id,
                    contents,
                    due: now,
                });
                self.bound_waiting();
            }
        }
        fresh
    }

    /// Outage records no message, submission or recovery refers to are
    /// retired; beyond [`OUTAGES`], the oldest reported ones first.
    pub fn retire_outages(&mut self) {
        let mut referenced: Vec<u64> = self
            .waiting
            .iter()
            .flat_map(|m| m.contents.outages.iter())
            .chain(self.backlog.iter().flat_map(|b| b.contents.outages.iter()))
            .chain(self.in_flight.iter().flat_map(|f| f.outages.iter()))
            .copied()
            .collect();
        referenced.extend(self.recovery.as_ref().map(|r| r.outage));
        self.outages
            .retain(|o| o.end.is_none() || !o.reported || referenced.contains(&o.id));
        self.bound_outages();
    }

    fn bound_outages(&mut self) {
        while self.outages.len() > OUTAGES {
            // The oldest record that is neither open, nor the pending
            // recovery's, nor one the snapshot in progress reports (Codex
            // PK13B-C13, C16); without one, the bound waits for their end.
            let kept = |o: &Outage| {
                o.end.is_none()
                    || self.recovery.as_ref().is_some_and(|r| r.outage == o.id)
                    || self.in_flight.as_ref().is_some_and(|f| f.outages.contains(&o.id))
            };
            let Some(i) = self.outages.iter().position(|o| !kept(o)) else {
                break;
            };
            let o = self.outages.remove(i);
            // Counted where it would have been reported: by each message
            // that refers to it, else by the next summary (Codex PK13B-C9).
            let mut counted = false;
            let contents = self
                .waiting
                .iter_mut()
                .map(|m| &mut m.contents)
                .chain(self.backlog.iter_mut().map(|b| &mut b.contents));
            for c in contents {
                if c.outages.contains(&o.id) {
                    c.outages.retain(|id| *id != o.id);
                    c.outages_omitted += 1;
                    counted = true;
                }
            }
            if !counted && !o.reported {
                self.outages_omitted += 1;
            }
        }
    }

    /// The outage whose recovery window is still open, with its record
    /// (handed to the State at startup, so that paths back keep joining it).
    pub fn recovering(&self) -> Option<&Outage> {
        let r = self.recovery.as_ref().filter(|r| !r.closed)?;
        self.outages.iter().find(|o| o.id == r.outage && o.end.is_some())
    }

    /// The open outage, if any (handed to the State at startup).
    pub fn open_outage(&self) -> Option<&Outage> {
        self.outages.iter().rev().find(|o| o.end.is_none())
    }

    /// `[notify.email]` removed: messages, retries and batches discarded
    /// (FR-MAIL-1), the outage records kept. Returns how many messages.
    pub fn discard(&mut self) -> usize {
        let n = self.waiting.len()
            + usize::from(self.backlog.is_some())
            + usize::from(self.batch.is_some())
            + usize::from(self.held.is_some());
        self.waiting.clear();
        self.backlog = None;
        self.batch = None;
        self.held = None;
        self.recovery = None;
        self.in_flight = None;
        for o in self.outages.iter_mut().filter(|o| o.end.is_some()) {
            o.reported = true;
        }
        self.retire_outages();
        n
    }

    /// The number of delayed messages (FR-MAIL-3's status).
    pub fn delayed(&self) -> u64 {
        self.backlog.as_ref().map_or(0, |b| b.contents.messages.max(1))
    }

    /// After a load: a submission found in progress is queued again with
    /// its Message-ID (FR-MAIL-5), due at once; times of another boot are
    /// translated (`rebase`).
    pub fn resume(&mut self, boot_id: &str, now: When, minute_ms: u64) {
        if self.boot_id != boot_id {
            self.rebase(now, minute_ms);
            self.boot_id = boot_id.to_owned();
        }
        // A batch held for a recovery that never started before the stop
        // (the decision was not read): an ordinary batch again, due now.
        if self.recovery.is_none()
            && let Some(mut h) = self.held.take()
        {
            // A newer open batch joins it, within one batch's bounds (Codex
            // PK13B-C22).
            if let Some(b) = self.batch.take() {
                h.omitted += b.omitted;
                for c in b.changes {
                    h.add(c);
                }
            }
            h.outage_end = false;
            h.deadline = now;
            self.batch = Some(h);
        }
        // A waiting message keeps its place: it was due, and is again.
        if let Some(f) = self.in_flight.take()
            && f.backlog
            && let Some(bl) = &mut self.backlog
        {
            bl.due = now;
            bl.last_id = f.id;
            bl.last_digest = f.digest;
        }
    }

    /// Across a reboot (FR-MAIL-5): a due time already passed by the
    /// system clock becomes due at once, one further than 15 min away is
    /// due in 15 min, any other keeps its remaining time; past times keep
    /// their age by the system clock.
    fn rebase(&mut self, now: When, minute_ms: u64) {
        let cap = 15 * minute_ms;
        let ahead = |w: &mut When| {
            let left = w.wall.saturating_sub(now.wall).min(cap);
            *w = When {
                boot: now.boot + left,
                wall: now.wall + left,
            };
        };
        let past = |w: &mut When| {
            let age = now.wall.saturating_sub(w.wall);
            w.boot = now.boot.saturating_sub(age);
            age.saturating_sub(now.boot)
        };
        if let Some(b) = &mut self.batch {
            ahead(&mut b.deadline);
        }
        if let Some(b) = &mut self.held {
            ahead(&mut b.deadline);
        }
        for m in self.waiting.iter_mut() {
            ahead(&mut m.due);
        }
        if let Some(bl) = &mut self.backlog {
            ahead(&mut bl.due);
            bl.age_base = past(&mut bl.first_failure);
            if let Some(a) = &mut bl.accelerated {
                past(a);
            }
        }
        if let Some(r) = &mut self.recovery {
            ahead(&mut r.closes);
        }
    }
}

#[cfg(test)]
mod tests;
