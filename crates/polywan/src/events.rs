//! Events (SPEC.md §8.1, FR-EV-1 to FR-EV-3) and their history for
//! `GET /v1/events` (FR-API-2).
//!
//! The State task owns the [`Bus`]: emitting assigns the sequence number,
//! serialises the event once (an event is small and bounded), stores it in
//! the ring under a short lock and offers it to every notifier's bounded
//! queue without waiting; a full queue drops the event for that notifier
//! and counts it (INV-8). Readers of the ring take copies of the stored
//! JSON under the lock and never serialise or wait under it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::value::RawValue;
use tokio::sync::{mpsc, watch};

use crate::doc::answer::MESSAGE_BYTES;
pub use crate::doc::event::{EventBody, FindingChange};
use crate::doc::{Bounded, Code, Object};
use crate::model::Family;

/// Bounds of the ring and of one response (FR-API-2).
pub const RING_EVENTS: usize = 1000;
pub const RING_BYTES: usize = 4 << 20;
/// The bytes of an events page around its events: the instance, the flags
/// and the punctuation; the separators are counted with the events, so
/// that a response holds at most [`RING_BYTES`] (FR-API-2).
pub const PAGE_ENVELOPE: usize = 256;
/// The largest event the ring keeps: every page, even of one event, then
/// fits its bound, and a page whose events leave this much room was not
/// cut by its bytes. Events are far smaller (bounded strings and lists).
pub const EVENT_BYTES: usize = 256 << 10;

/// One event (FR-EV-2): the envelope of every type, and the type with its
/// contents, the typed [`EventBody`] (FR-EV-1). Messages and reasons are
/// built from selected operational fields, never from error chains
/// (FR-API-2). The notification test's synthetic event is another
/// document ([`crate::doc::event::NotifyTestEvent`]), never an `Event`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Event {
    pub seq: u64,
    pub instance: String,
    /// RFC 3339, UTC, milliseconds.
    pub time: String,
    #[serde(flatten)]
    pub body: EventBody,
    /// Its kind and name, with the uplink and the family where they apply.
    pub object: Object,
    pub message: Bounded<MESSAGE_BYTES>,
    /// For an event that concerns one finding: its code and the other
    /// codes of its incident (FR-API-7).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Code>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<Code>,
    /// For a state event that concerns several findings (`overlay_changed`,
    /// `vpn_default_changed`, `offload_changed`): those that changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<FindingChange>,
}

impl Event {
    /// The `type` word.
    pub fn kind(&self) -> &'static str {
        self.body.type_str()
    }
}

/// What an emitter provides; the bus adds the rest. The object is the
/// daemon unless the emitter names another.
#[derive(Clone, Debug)]
pub struct NewEvent {
    pub body: EventBody,
    pub object: Object,
    pub message: String,
    pub code: Option<Code>,
    pub related: Vec<Code>,
    pub findings: Vec<FindingChange>,
}

impl NewEvent {
    pub fn new(body: EventBody, message: impl Into<String>) -> NewEvent {
        NewEvent {
            body,
            object: Object::daemon(),
            message: message.into(),
            code: None,
            related: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub fn object(mut self, object: Object) -> NewEvent {
        self.object = object;
        self
    }

    pub fn path(self, uplink: &str, family: Family) -> NewEvent {
        self.object(Object::path(uplink, family))
    }

    pub fn uplink(self, uplink: &str) -> NewEvent {
        self.object(Object::uplink(uplink))
    }

    pub fn family(self, family: Family) -> NewEvent {
        self.object(Object::family(family))
    }

    /// The finding the event concerns, and the other codes of its incident.
    pub fn code(mut self, code: Code, related: Vec<Code>) -> NewEvent {
        self.code = Some(code);
        self.related = related;
        self
    }
}

/// A notifier's queue (FR-EV-3): at most `capacity` events and
/// `max_bytes` of serialised event data, of the selected types only.
struct Notifier {
    name: &'static str,
    tx: mpsc::Sender<(Arc<Event>, usize)>,
    bytes: Arc<AtomicUsize>,
    max_bytes: usize,
    /// `None`: every type.
    select: Option<Vec<String>>,
    dropped: u64,
}

/// The receiving end of a notifier's queue.
pub struct Queue {
    rx: mpsc::Receiver<(Arc<Event>, usize)>,
    bytes: Arc<AtomicUsize>,
}

impl Queue {
    pub async fn recv(&mut self) -> Option<Arc<Event>> {
        let (e, n) = self.rx.recv().await?;
        self.bytes.fetch_sub(n, Ordering::Relaxed);
        Some(e)
    }

    /// An event already queued, without waiting.
    pub fn try_recv(&mut self) -> Option<Arc<Event>> {
        let (e, n) = self.rx.try_recv().ok()?;
        self.bytes.fetch_sub(n, Ordering::Relaxed);
        Some(e)
    }
}

/// The emitter, owned by the State task.
pub struct Bus {
    instance: String,
    seq: u64,
    ring: Arc<Mutex<Ring>>,
    latest: watch::Sender<u64>,
    notifiers: Vec<Notifier>,
}

impl Bus {
    pub fn new(instance: String) -> Bus {
        Bus {
            ring: Arc::new(Mutex::new(Ring::new(instance.clone()))),
            instance,
            seq: 0,
            latest: watch::channel(0).0,
            notifiers: Vec::new(),
        }
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// The history, for the API's readers.
    pub fn ring(&self) -> Arc<Mutex<Ring>> {
        Arc::clone(&self.ring)
    }

    /// The latest sequence number, for long polls.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.latest.subscribe()
    }

    /// A notifier's queue, of at most `capacity` events and `max_bytes` of
    /// serialised event data, receiving every type until [`Bus::select`].
    pub fn add_notifier(&mut self, name: &'static str, capacity: usize, max_bytes: usize) -> Queue {
        let (tx, rx) = mpsc::channel(capacity);
        let bytes = Arc::new(AtomicUsize::new(0));
        self.notifiers.push(Notifier {
            name,
            tx,
            bytes: Arc::clone(&bytes),
            max_bytes,
            select: None,
            dropped: 0,
        });
        Queue { rx, bytes }
    }

    /// The event types a notifier receives from now on (FR-MAIL-2:
    /// selection precedes admission); `None` for every type.
    pub fn select(&mut self, name: &str, types: Option<Vec<String>>) {
        for n in self.notifiers.iter_mut().filter(|n| n.name == name) {
            n.select = types.clone();
        }
    }

    /// Events dropped per notifier (`polywan_events_dropped_total`).
    pub fn dropped(&self) -> Vec<(&'static str, u64)> {
        self.notifiers.iter().map(|n| (n.name, n.dropped)).collect()
    }

    pub fn emit(&mut self, new: NewEvent) -> Arc<Event> {
        // FR-EV-1: the object kinds of its type (an empty list: any); the
        // test builds stop at a mismatch.
        let kinds = new.body.event_type().objects();
        if !kinds.is_empty() && !kinds.contains(&new.object.kind) {
            tracing::error!(
                "internal: a {} event names a {} object",
                new.body.type_str(),
                new.object.kind.as_str()
            );
            debug_assert!(
                false,
                "{} with a {} object",
                new.body.type_str(),
                new.object.kind.as_str()
            );
        }
        self.seq += 1;
        let event = Arc::new(Event {
            seq: self.seq,
            instance: self.instance.clone(),
            time: now_rfc3339(),
            body: new.body,
            object: new.object,
            message: Bounded::new(new.message),
            code: new.code,
            related: new.related,
            findings: new.findings,
        });
        let stored = StoredEvent::new(&event);
        let size = stored.len();
        self.ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event.seq, stored);
        for n in &mut self.notifiers {
            if n.select.as_ref().is_some_and(|t| !t.iter().any(|k| k == event.kind())) {
                continue;
            }
            // Counted before sending: the receiver subtracts what it takes.
            if n.bytes.fetch_add(size, Ordering::Relaxed) + size > n.max_bytes
                || n.tx.try_send((Arc::clone(&event), size)).is_err()
            {
                n.bytes.fetch_sub(size, Ordering::Relaxed);
                n.dropped += 1;
            }
        }
        self.latest.send_replace(event.seq);
        event
    }
}

/// An event as the ring stores it: serialised once, and only from an
/// [`Event`], so that the events page publishes nothing but events.
/// Pages write it as it is, without parsing it again.
#[derive(Clone, Debug, Serialize)]
pub struct StoredEvent(Arc<RawValue>);

impl StoredEvent {
    pub fn new(event: &Event) -> StoredEvent {
        // Serialising an event cannot fail (string keys, no fallible field).
        let raw = serde_json::value::to_raw_value(event)
            .unwrap_or_else(|_| RawValue::from_string("null".into()).expect("null is JSON"));
        StoredEvent(raw.into())
    }

    /// Ring tests only: a stored event of a given size (a JSON string).
    #[cfg(test)]
    fn raw(size: usize) -> StoredEvent {
        let json = format!("\"{}\"", "x".repeat(size.saturating_sub(2)));
        StoredEvent(RawValue::from_string(json).unwrap().into())
    }

    pub fn len(&self) -> usize {
        self.0.get().len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.get().is_empty()
    }

    pub fn as_str(&self) -> &str {
        self.0.get()
    }
}

impl PartialEq for StoredEvent {
    fn eq(&self, other: &StoredEvent) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for StoredEvent {}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for StoredEvent {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        Event::schema_name()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        Event::schema_id()
    }

    fn json_schema(g: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Event::json_schema(g)
    }
}

/// The in-memory history: at most [`RING_EVENTS`] events and
/// [`RING_BYTES`] of serialised data, the oldest evicted first.
pub struct Ring {
    instance: String,
    events: VecDeque<(u64, StoredEvent)>,
    bytes: usize,
    /// The ranges of events left out for their size, newest last, while
    /// they reach into the history: a page that would include one says
    /// `truncated`. A retained event separates two ranges, so they are
    /// bounded with the history.
    left_out: VecDeque<(u64, u64)>,
    /// The newest sequence number given, an event left out for its size
    /// included: what the notification watch says, so that a page and a
    /// wait agree on where the history ends.
    newest: u64,
}

/// One response of `GET /v1/events` (FR-API-2).
#[derive(Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EventsPage {
    pub instance: String,
    pub reset: bool,
    pub truncated: bool,
    /// The sequence number of the newest event (0 before the first), one
    /// left out for its size included: a client reading the history up to
    /// now stops there, and a page without events whose `latest` is beyond
    /// the cursor moves the cursor to it.
    pub latest: u64,
    /// Oldest first.
    pub events: Vec<StoredEvent>,
}

impl Ring {
    fn new(instance: String) -> Ring {
        Ring {
            instance,
            events: VecDeque::new(),
            bytes: 0,
            left_out: VecDeque::new(),
            newest: 0,
        }
    }

    fn push(&mut self, seq: u64, json: StoredEvent) {
        self.newest = self.newest.max(seq);
        if json.len() > EVENT_BYTES {
            tracing::warn!(
                seq,
                bytes = json.len(),
                "an event too large for the API's history is left out of it"
            );
            match self.left_out.back_mut() {
                Some((_, last)) if *last + 1 == seq => *last = seq,
                _ => self.left_out.push_back((seq, seq)),
            }
            return;
        }
        self.bytes += json.len();
        self.events.push_back((seq, json));
        while self.events.len() > RING_EVENTS || self.bytes > RING_BYTES {
            match self.events.pop_front() {
                Some((_, old)) => self.bytes -= old.len(),
                None => break,
            }
        }
        // Ranges wholly before the history are evictions now, reported as
        // such.
        let oldest = self.events.front().map_or(seq, |(s, _)| *s);
        while self.left_out.front().is_some_and(|(_, last)| *last < oldest) {
            self.left_out.pop_front();
        }
    }

    /// The newest sequence number, an event left out for its size
    /// included (a client's cursor advances past it).
    pub fn latest(&self) -> u64 {
        self.newest
    }

    /// The events after `after` of instance `instance`, at most `limit` and
    /// `max_bytes`. Another instance, or an `after` beyond the latest
    /// event, resets the cursor to the start of the history; history
    /// evicted since `after` is reported as truncated (FR-API-2).
    pub fn page(&self, instance: Option<&str>, after: Option<u64>, limit: usize, max_bytes: usize) -> EventsPage {
        let latest = self.latest();
        let reset = instance.is_some_and(|i| i != self.instance) || after.is_some_and(|a| a > latest);
        let after = if reset { None } else { after };
        let oldest = self.events.front().map_or(latest + 1, |(s, _)| *s);
        let mut truncated = after.is_some_and(|a| a + 1 < oldest);
        let mut events = Vec::new();
        let mut bytes = 0;
        let mut last = after;
        let mut cut = false;
        for (seq, json) in &self.events {
            if after.is_some_and(|a| *seq <= a) {
                continue;
            }
            // At least one event (it fits: EVENT_BYTES), so that a client
            // always advances; each event with its separator in the array.
            if events.len() >= limit.min(RING_EVENTS) || (!events.is_empty() && bytes + json.len() + 1 > max_bytes) {
                cut = true;
                break;
            }
            bytes += json.len() + 1;
            events.push(json.clone());
            last = Some(*seq);
        }
        // An event left out for its size within the events returned, or
        // after them when the page reached the end of the history.
        let end = if cut { last.unwrap_or(0) } else { u64::MAX };
        let from = after.map_or(0, |a| a + 1);
        truncated |= self.left_out.iter().any(|(first, last)| *last >= from && *first <= end);
        EventsPage {
            instance: self.instance.clone(),
            reset,
            truncated,
            latest,
            events,
        }
    }
}

/// A random instance identifier (FR-EV-2).
pub fn instance_id() -> String {
    let mut b = [0u8; 16];
    // Without randomness, the start time still separates runs.
    if getrandom::fill(&mut b).is_err() {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        b = n.to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Findings of a state event's lifecycle (FR-EV-1), by code and object,
/// each with its severity and substance ([`crate::doc::Finding::substance`]).
pub type Substances = std::collections::BTreeMap<(Code, Object), (crate::doc::Severity, String)>;

/// What changed between `before` and `after`: a finding that appeared,
/// ended, or changed its severity or substance (FR-EV-1's material
/// change), in (code, object) order.
pub fn finding_changes(before: &Substances, after: &Substances) -> Vec<FindingChange> {
    let keys: std::collections::BTreeSet<&(Code, Object)> = before.keys().chain(after.keys()).collect();
    keys.into_iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .map(|k| FindingChange {
            code: k.0,
            object: k.1.clone(),
            old: before.get(k).map(|v| v.0),
            new: after.get(k).map(|v| v.0),
        })
        .collect()
}

/// The [`Substances`] of `findings`: each by code and object, with its
/// severity and substance.
pub fn substances<'a>(findings: impl IntoIterator<Item = &'a crate::doc::Finding>) -> Substances {
    findings
        .into_iter()
        .map(|f| {
            (
                (f.code(), f.object().clone()),
                (f.severity(), f.substance().into_owned()),
            )
        })
        .collect()
}

/// RFC 3339 in UTC with milliseconds (`2026-10-05T01:02:03.456Z`).
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, day) = civil(days as i64);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

/// The current time as [`rfc3339`] writes it.
pub fn now_rfc3339() -> String {
    rfc3339(SystemTime::now())
}

/// The time [`rfc3339`] wrote; `None` for any other form.
pub fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    let b = text.as_bytes();
    if b.len() != 24 || [4, 7, 10, 13, 16, 19, 23].map(|i| b[i]) != *b"--T::.Z" {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<u64> {
        let t = text.get(r)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok())?
    };
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (h, min, sec, ms) = (n(11..13)?, n(14..16)?, n(17..19)?, n(20..23)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || sec > 59 {
        return None;
    }
    // The inverse of `civil` (Howard Hinnant's days_from_civil).
    let y = y as i64 - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = u64::try_from(era * 146_097 + doe - 719_468).ok()?;
    let secs = days * 86_400 + h * 3600 + min * 60 + sec;
    Some(UNIX_EPOCH + std::time::Duration::from_millis(secs * 1000 + ms))
}

/// Year, month and day of a day count since 1970-01-01 (proleptic
/// Gregorian; Howard Hinnant's algorithm).
pub(crate) fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::Value;

    use super::*;
    use crate::doc::{HealthState, TransitionReason};

    #[test]
    fn rfc3339_is_read_back() {
        for ms in [0, 951_782_400_123, 1_793_000_000_456, 4_102_444_799_999] {
            let t = UNIX_EPOCH + Duration::from_millis(ms);
            assert_eq!(parse_rfc3339(&rfc3339(t)), Some(t), "{}", rfc3339(t));
        }
        for bad in [
            "",
            "2026-10-05T01:02:03Z",
            "2026-13-05T01:02:03.456Z",
            "2026-1x-05T01:02:03.456Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let at = |s: u64, ms: u64| rfc3339(UNIX_EPOCH + Duration::from_secs(s) + Duration::from_millis(ms));
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(at(1_791_158_400 + 3723, 999), "2026-10-05T01:02:03.999Z");
        assert_eq!(at(4_107_542_399, 0), "2100-02-28T23:59:59.000Z");
    }

    #[test]
    fn events_carry_sequence_instance_and_fields() {
        let mut bus = Bus::new("abc".into());
        let mut rx = bus.add_notifier("email", 1, usize::MAX);
        let e = bus.emit(
            NewEvent::new(
                EventBody::PathStateChanged {
                    old: HealthState::Up,
                    new: HealthState::Down,
                    reason: TransitionReason::CarrierLost,
                    link: crate::doc::event::LinkChange::default(),
                    failure: None,
                },
                "uplink a ipv4: up -> down (carrier_lost)",
            )
            .path("a", Family::V4),
        );
        assert_eq!((e.seq, e.instance.as_str()), (1, "abc"));
        let json: Value =
            serde_json::from_str(bus.ring().lock().unwrap().page(None, None, 10, RING_BYTES).events[0].as_str())
                .unwrap();
        assert_eq!(json["type"], "path_state_changed");
        assert_eq!(
            (&json["old"], &json["reason"]),
            (&Value::from("up"), &Value::from("carrier_lost"))
        );
        assert_eq!(
            (&json["object"]["kind"], &json["object"]["family"]),
            (&Value::from("path"), &Value::from("ipv4"))
        );
        assert!(json.get("test").is_none());
        // The notifier's queue holds one event: the second is dropped and
        // counted, routing never waits.
        bus.emit(NewEvent::new(
            EventBody::DaemonStopping {
                signal: "TERM".into(),
                on_shutdown: crate::doc::OnShutdown::Keep,
            },
            "stopping",
        ));
        assert_eq!(bus.dropped(), [("email", 1)]);
        assert_eq!(rx.try_recv().unwrap().seq, 1);
        assert_eq!(*bus.subscribe().borrow(), 2);
    }

    #[test]
    fn notifiers_receive_selected_types_within_their_byte_bound() {
        let mut bus = Bus::new("abc".into());
        let mut rx = bus.add_notifier("email", 10, 400);
        bus.select("email", Some(vec!["daemon_started".into()]));
        bus.emit(NewEvent::new(
            EventBody::ReloadFailed {
                digest: None,
                codes: Vec::new(),
            },
            "not selected",
        ));
        bus.emit(NewEvent::new(EventBody::daemon_started(), "x".repeat(100)));
        // Selected, but beyond the 400 bytes with the first one: dropped.
        bus.emit(NewEvent::new(EventBody::daemon_started(), "x".repeat(200)));
        assert_eq!(bus.dropped(), [("email", 1)]);
        assert_eq!(rx.try_recv().unwrap().seq, 2);
        assert!(rx.try_recv().is_none());
        // Taken events free their bytes.
        bus.emit(NewEvent::new(EventBody::daemon_started(), "x".repeat(200)));
        assert_eq!(rx.try_recv().unwrap().seq, 4);
        bus.select("email", None);
        bus.emit(NewEvent::new(
            EventBody::ReloadFailed {
                digest: None,
                codes: Vec::new(),
            },
            "every type",
        ));
        assert_eq!(rx.try_recv().unwrap().seq, 5);
    }

    fn ring_of(n: u64, size: usize) -> Ring {
        let mut r = Ring::new("i1".into());
        for seq in 1..=n {
            r.push(seq, StoredEvent::raw(size));
        }
        r
    }

    #[test]
    fn the_ring_keeps_its_bounds() {
        let r = ring_of(1500, 10);
        assert_eq!((r.events.len(), r.latest()), (1000, 1500));
        // 4 MiB hold 20 events of 200 KiB, not 21.
        let r = ring_of(30, 200 << 10);
        assert_eq!(r.events.len(), 20);
        assert_eq!(r.bytes, 20 * (200 << 10));
        // An event over its own bound is left out, so that a page of it
        // alone still fits the response's bound.
        let mut r = ring_of(3, EVENT_BYTES + 1);
        assert_eq!((r.events.len(), r.bytes), (0, 0));
        // A page that would include it says `truncated`, one after it not.
        r.push(4, StoredEvent::raw(10));
        r.push(5, StoredEvent::raw(EVENT_BYTES + 1));
        assert!(r.page(None, None, 10, RING_BYTES).truncated);
        assert!(r.page(Some("i1"), Some(4), 10, RING_BYTES).truncated);
        r.push(6, StoredEvent::raw(10));
        assert!(!r.page(Some("i1"), Some(5), 10, RING_BYTES).truncated);
        assert!(
            !r.page(Some("i1"), None, 1, RING_BYTES).truncated,
            "a page ending before it"
        );
        assert_eq!(r.page(None, None, 1, RING_BYTES).latest, 6);
        // A trailing event left out (PK17-2): `latest` names it, so that a
        // client's cursor moves past it and its next wait waits.
        r.push(7, StoredEvent::raw(EVENT_BYTES + 1));
        let p = r.page(Some("i1"), Some(6), 10, RING_BYTES);
        assert_eq!((p.events.len(), p.truncated, p.latest), (0, true, 7));
        let p = r.page(Some("i1"), Some(7), 10, RING_BYTES);
        assert_eq!((p.reset, p.truncated, p.events.len()), (false, false, 0));
        // An interior gap stays known while later ranges come and go.
        let mut r = Ring::new("i1".into());
        r.push(1, StoredEvent::raw(10));
        r.push(2, StoredEvent::raw(EVENT_BYTES + 1));
        r.push(3, StoredEvent::raw(10));
        for seq in 4..=1003 {
            r.push(seq, StoredEvent::raw(EVENT_BYTES + 1));
        }
        r.push(1004, StoredEvent::raw(10));
        let p = r.page(None, None, 2, RING_BYTES);
        assert_eq!(p.events.len(), 2);
        assert!(p.truncated, "2 lies between the events returned");
    }

    #[test]
    fn pages_follow_the_cursor() {
        let r = ring_of(1500, 10);
        let p = r.page(Some("i1"), Some(1400), 1000, RING_BYTES);
        assert_eq!((p.reset, p.truncated, p.events.len()), (false, false, 100));
        // History evicted since the cursor.
        let p = r.page(Some("i1"), Some(10), 50, RING_BYTES);
        assert_eq!((p.reset, p.truncated, p.events.len()), (false, true, 50));
        // Another instance, or a cursor beyond the latest event: from the
        // start of the history.
        for p in [
            r.page(Some("other"), Some(1400), 5, RING_BYTES),
            r.page(Some("i1"), Some(9999), 5, RING_BYTES),
        ] {
            assert_eq!((p.reset, p.truncated, p.events.len()), (true, false, 5));
        }
        // Nothing new: an empty page.
        assert!(r.page(Some("i1"), Some(1500), 10, RING_BYTES).events.is_empty());
        // The byte bound, at least one event.
        assert_eq!(r.page(None, None, 1000, 25).events.len(), 2);
        assert_eq!(r.page(None, None, 1000, 1).events.len(), 1);
    }
}
