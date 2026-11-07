//! The bodies of ordinary messages, built from the retained data at each
//! attempt (FR-MAIL-1 to FR-MAIL-3, FR-MAIL-5): a notification, a
//! suppression notice, the backlog's delayed notifications, and the outage
//! summary, whose summary part comes first and is never cut.

use std::fmt::Write as _;
use std::time::{Duration, UNIX_EPOCH};

use super::queue::{Contents, Outage, Shape, Stamp, When};
use super::{BATCH_BYTES, BATCH_CHANGES};

/// The room a body keeps beside its changes: the introduction, the
/// summary of the latest outage (at most [`super::queue::BACK`] paths
/// back, the paths still down), the records of the other outages (at most
/// [`super::queue::OUTAGES`]) and the counts. The backlog's changes are
/// bounded to the body limit less this, so that a snapshot always fits.
pub const RESERVE: usize = 32 << 10;

/// What a body needs besides the contents.
pub struct Context<'a> {
    pub host: Option<&'a str>,
    pub max_per_hour: u32,
    /// The outage records (FR-MAIL-5).
    pub outages: &'a [Outage],
    /// For a backlog: since when submissions fail.
    pub first_failure: Option<When>,
}

/// The system clock's time of `ms` (RFC 3339, UTC).
pub fn time(ms: u64) -> String {
    crate::events::rfc3339(UNIX_EPOCH + Duration::from_millis(ms))
}

pub fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A duration in words: `1 h 2 min 3 s`.
pub fn duration(ms: u64) -> String {
    let s = ms / 1000;
    let (h, m, s) = (s / 3600, s % 3600 / 60, s % 60);
    match (h, m) {
        (0, 0) => format!("{s} s"),
        (0, _) => format!("{m} min {s} s"),
        _ => format!("{h} h {m} min {s} s"),
    }
}

/// The earliest time the system clock can show for a machine running this
/// release: its build time (`SOURCE_DATE_EPOCH` at the build, as the
/// release builds set it), else a fixed floor (2026-11-01).
pub fn build_floor_ms() -> u64 {
    const FLOOR_S: u64 = 1_793_491_200;
    option_env!("SOURCE_DATE_EPOCH")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(FLOOR_S)
        .max(FLOOR_S)
        * 1000
}

/// An outage's duration (FR-MAIL-5): within one boot on `CLOCK_BOOTTIME`;
/// across a reboot by the system clock, uncertain when, at either end, the
/// kernel reported the clock unsynchronised (or could not say), the clock
/// was earlier than the release's build time, or the end is earlier than
/// the start. Returns the milliseconds and the reason it is uncertain.
pub fn outage_duration(start: &Stamp, end: &Stamp, floor_ms: u64) -> (u64, Option<&'static str>) {
    if start.boot_id == end.boot_id {
        return (end.boot.saturating_sub(start.boot), None);
    }
    let ms = end.wall.saturating_sub(start.wall);
    let why = if end.wall < start.wall {
        Some("the system clock shows the end before the start")
    } else if start.wall < floor_ms || end.wall < floor_ms {
        Some("the system clock was set earlier than this release")
    } else if start.synced != Some(true) || end.synced != Some(true) {
        Some("the system clock was not synchronised at one end, across a reboot")
    } else {
        None
    };
    (ms, why)
}

fn lines(s: &mut String, c: &Contents) {
    for ch in &c.changes {
        s.push_str(&ch.line);
    }
}

/// The counts a message reports beside its changes.
fn counts(s: &mut String, c: &Contents, max_per_hour: u32) {
    let mut first = true;
    let mut line = |s: &mut String, text: String| {
        if first {
            s.push('\n');
            first = false;
        }
        let _ = writeln!(s, "{text}");
    };
    if c.omitted > 0 {
        line(
            s,
            format!(
                "{} left out (a message lists at most {BATCH_CHANGES} changes and {} KiB of them per coalescing window, and delayed notifications keep the most recent changes).",
                plural(c.omitted, "further change was", "further changes were"),
                BATCH_BYTES >> 10
            ),
        );
    }
    if c.messages_omitted > 0 {
        line(
            s,
            format!(
                "{} left out entirely by these bounds.",
                plural(c.messages_omitted, "notification was", "notifications were")
            ),
        );
    }
    if c.suppressed > 0 {
        line(
            s,
            format!(
                "{} suppressed by notify.email.max_per_hour before this message.",
                plural(c.suppressed, "notification was", "notifications were")
            ),
        );
    }
    if c.notice {
        line(
            s,
            format!(
                "The limit of {} per hour (notify.email.max_per_hour) was reached: further notifications are suppressed until the rolling hour leaves room, and the next message reports how many.",
                plural(u64::from(max_per_hour), "notification", "notifications")
            ),
        );
    }
    if c.outages_omitted > 0 {
        line(
            s,
            format!(
                "{} left out.",
                plural(
                    c.outages_omitted,
                    "earlier outage record was",
                    "earlier outage records were"
                )
            ),
        );
    }
}

fn on(host: Option<&str>) -> String {
    host.map(|h| format!(" on {h}")).unwrap_or_default()
}

/// The summary of the latest outage and the records of the others.
fn outages(s: &mut String, c: &Contents, all: &[Outage]) {
    let floor = build_floor_ms();
    let mut records = c.outages.iter().filter_map(|id| all.iter().find(|o| o.id == *id));
    if let Some(o) = records.next() {
        let _ = write!(s, "Connectivity was lost at {}", time(o.start.wall));
        match &o.end {
            Some(end) => {
                let (ms, why) = outage_duration(&o.start, end, floor);
                let _ = write!(s, " and returned at {}, after {}", time(end.wall), duration(ms));
                if let Some(why) = why {
                    let _ = write!(s, " (uncertain: {why})");
                }
                s.push_str(".\n");
            }
            None => s.push_str(".\n"),
        }
        if !o.back.is_empty() {
            s.push_str("\nLines back, in order:\n");
            for b in &o.back {
                let _ = writeln!(s, "  {} at {}", b.path, time(b.wall));
            }
        }
        if o.down.is_empty() {
            s.push_str("\nEvery line was back when this summary was composed.\n");
        } else {
            let _ = writeln!(s, "\nStill down when this summary was composed: {}.", o.down.join(", "));
        }
    }
    let others: Vec<&Outage> = records.collect();
    if !others.is_empty() {
        s.push_str("\nEarlier outages, while this summary waited:\n");
        for o in others {
            let _ = write!(s, "  from {}", time(o.start.wall));
            if let Some(end) = &o.end {
                let (ms, why) = outage_duration(&o.start, end, floor);
                let _ = write!(
                    s,
                    " to {} ({}{})",
                    time(end.wall),
                    duration(ms),
                    if why.is_some() { ", uncertain" } else { "" }
                );
            }
            s.push('\n');
        }
    }
}

/// A message's body.
pub fn render(shape: Shape, c: &Contents, x: &Context) -> String {
    let mut s = String::new();
    let n = c.changes.len() as u64 + c.omitted;
    match shape {
        Shape::Notification => {
            let _ = writeln!(s, "PolyWAN{} reports {}:\n", on(x.host), plural(n, "change", "changes"));
            lines(&mut s, c);
        }
        Shape::Suppressed => {
            let _ = writeln!(
                s,
                "PolyWAN{} reached its limit of {} per hour (notify.email.max_per_hour).\n\nFurther notifications are suppressed until the rolling hour leaves room; the next notification reports how many were suppressed. At most one such notice is sent per hour.",
                on(x.host),
                plural(u64::from(x.max_per_hour), "notification", "notifications")
            );
            return s;
        }
        Shape::Delayed => {
            let since = x.first_failure.map(|f| time(f.wall)).unwrap_or_default();
            let _ = writeln!(
                s,
                "PolyWAN{} could not send its notifications since {since}: the mail program did not accept them. Here they are in one message, oldest first ({} from {}).\n",
                on(x.host),
                plural(n, "change", "changes"),
                plural(c.messages.max(1), "notification", "notifications")
            );
            lines(&mut s, c);
        }
        Shape::Summary => {
            let _ = writeln!(s, "PolyWAN{}: outage summary\n", on(x.host));
            outages(&mut s, c, x.outages);
            if !c.changes.is_empty() || c.omitted > 0 {
                match x.first_failure {
                    Some(f) => {
                        let _ = writeln!(
                            s,
                            "\nNotifications that could not be sent since {}, oldest first ({}):\n",
                            time(f.wall),
                            plural(n, "change", "changes")
                        );
                    }
                    None => {
                        let _ = writeln!(s, "\nChanges ({}):\n", plural(n, "change", "changes"));
                    }
                }
                lines(&mut s, c);
            }
        }
    }
    counts(&mut s, c, x.max_per_hour);
    s
}
