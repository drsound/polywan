//! The DNS bootstrap windows (SPEC.md FR-KS-10, IMPL-5's window record;
//! design note 9 D13 as amended in round 1: PK9-D12, PK9-F2). An opted-in
//! overlay's window opens, while the kill switch is on and some declared
//! uplink is ready, when its tunnel cannot start without resolving a name:
//! a WireGuard device present with no peer or a peer without an endpoint,
//! a Tailscale daemon that needs to log in or is starting. The opening
//! conditions are evaluated at startup, when the option or the kill switch
//! is turned on, when the interface appears and when an uplink becomes
//! ready, never at an unchanged reload; at most one window per overlay in
//! 10 minutes, its opening time persisted with the boot identifier before
//! the set element is written (a failed write opens nothing, and the
//! opening is checked again when the write completes). A window closes
//! when the overlay can start (a complete WireGuard dump showing a peer
//! and an endpoint for every peer, read once a second while it is open;
//! tailscaled running), after 2 minutes (the daemon's deadline on
//! `CLOCK_BOOTTIME`, the element's timeout in the kernel), when the option,
//! the overlay or the kill switch goes, and at a clean stop.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use crate::config::Resolved;
use crate::doc::{BootstrapWindowReason, Object, ObjectKind, WindowState};
use crate::events::{EventBody, NewEvent, rfc3339};
use crate::model::UplinkId;
use crate::nft::{Window, WindowKind};
use crate::state::WindowRecord;

/// A window's length.
pub const LENGTH_MS: u64 = 120_000;

/// At most one opening per overlay in this time.
pub const ALLOWANCE_MS: u64 = 600_000;

/// How long no window opens when the window record could not be read.
pub const RECORD_MISSING_MS: u64 = 600_000;

/// How often an open window's WireGuard device is read.
pub const POLL: Duration = Duration::from_secs(1);

/// Whether an overlay needs a window, as its tunnel shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Its interface is absent.
    Absent,
    /// Not known yet (no complete read, no answer from tailscaled).
    Unknown,
    /// It cannot start without resolving a name: no peer or a peer
    /// without an endpoint; tailscaled needs to log in or is starting.
    Bootstrap,
    /// It can start: every peer has an endpoint; tailscaled runs.
    Ready,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Open {
    id: UplinkId,
    deadline_ms: u64,
}

/// An opening waiting for its record's write.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Writing {
    seq: u64,
    interface: String,
    opened_ms: u64,
    /// What the opening was decided on: the configuration and the
    /// interface's index.
    digest: String,
    ifindex: u32,
    /// The record as it will be once written.
    record: WindowRecord,
}

/// What a pass decided: the record to write for an opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub seq: u64,
    pub record: WindowRecord,
}

/// An overlay's state for the pass: its interface's index when present,
/// whether it needs a window, and whether it can send at all (a peer with
/// an endpoint, tailscaled running), which ends the warning after an
/// expiry while a window still waits for every peer (FR-ROUTE-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub ifindex: Option<u32>,
    pub need: Need,
    pub can_send: bool,
}

/// The State's bootstrap windows.
#[derive(Debug, Default)]
pub struct Windows {
    boot_id: String,
    record: WindowRecord,
    /// Until when no window opens, and why: the record could not be read
    /// or was missing beside a manifest (IMPL-5).
    blocked: Option<(u64, String)>,
    open: BTreeMap<String, Open>,
    writing: Option<Writing>,
    /// Overlays whose opening conditions are to be evaluated.
    due: BTreeSet<String>,
    /// The overlays' indexes and the ready uplinks of the last pass, for
    /// the triggers.
    present: BTreeMap<String, u32>,
    ready: BTreeSet<UplinkId>,
    /// Overlays whose last window closed at its bound, or that a trigger
    /// found waiting when the 10-minute limit allowed no window (a restart
    /// included), and that have not been able to start since, with when
    /// the next window may open: the kill switch blocks their name's lookup
    /// until another window opens (FR-ROUTE-7's warning).
    expired: BTreeMap<String, Expiry>,
}

/// When an expired (or refused) overlay's next window may open: on `CLOCK_BOOTTIME`,
/// which decides, and on the wall clock as the warning and the status
/// name it (kept unless the clock moves by more than a second, so that
/// the text does not change at every pass).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Expiry {
    next_ms: u64,
    wall: SystemTime,
}

/// An opted-in overlay's window as the status shows it (FR-API-6).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WindowStatus {
    pub overlay: String,
    /// `open` or `closed`.
    pub state: &'static str,
    /// While open, its end (RFC 3339, UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// While closed, when the next may open, if not at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_allowed: Option<String>,
}

/// `bootstrap_record_missing`'s summary and detail: the record at `path`
/// could not be read (`why`), no window opens before `until`.
pub fn record_missing_texts(path: &std::path::Path, why: &str, until: SystemTime) -> (String, String) {
    let (path, until) = (path.display(), rfc3339(until));
    (
        format!("no DNS bootstrap window opens until {until}: the window record could not be read"),
        format!(
            "Nothing to do: PolyWAN writes the record again at the next opening. Why: the window record ({path}) could not be read ({why}), so PolyWAN cannot tell when each overlay's DNS bootstrap window last opened, and opens none during the first 10 minutes after startup, until {until}, so that a restart cannot open one earlier than allowed."
        ),
    )
}

/// The wall-clock time of `ms` on `CLOCK_BOOTTIME`, seen at `now_ms`.
pub(crate) fn wall(ms: u64, now_ms: u64) -> SystemTime {
    let now = SystemTime::now();
    if ms >= now_ms {
        now + Duration::from_millis(ms - now_ms)
    } else {
        now.checked_sub(Duration::from_millis(now_ms - ms)).unwrap_or(now)
    }
}

fn event(interface: &str, new: WindowState, end: Option<String>, reason: Option<BootstrapWindowReason>) -> NewEvent {
    let message = match (&end, reason) {
        (Some(e), _) => format!("DNS bootstrap open for {interface} until {e}"),
        (None, Some(r)) => format!("DNS bootstrap for {interface} closed ({})", r.as_str()),
        (None, None) => format!("DNS bootstrap for {interface} closed"),
    };
    NewEvent::new(
        EventBody::BootstrapWindowChanged {
            new: Some(new),
            end,
            reason,
        },
        message,
    )
    .object(Object::new(ObjectKind::Overlay, interface))
}

/// The opted-in overlays of `cfg` while the kill switch is on.
fn opted(cfg: &Resolved) -> impl Iterator<Item = &crate::config::ResolvedOverlay> {
    let on = cfg.routing.overlay_kill_switch && cfg.firewall.mode == crate::config::FirewallMode::Managed;
    cfg.overlays.iter().filter(move |o| on && o.bootstrap_dns)
}

impl Windows {
    /// The windows at startup: the record read (`None`: missing), whether
    /// a manifest existed, a read's error; every opted-in overlay is
    /// evaluated (startup is a trigger).
    pub fn new(
        cfg: &Resolved,
        boot_id: &str,
        record: Result<Option<WindowRecord>, String>,
        manifest: bool,
        now_ms: u64,
    ) -> Windows {
        let (record, blocked) = match record {
            Ok(Some(r)) => (r, None),
            Ok(None) if !manifest => (WindowRecord::default(), None),
            Ok(None) => (
                WindowRecord::default(),
                Some((
                    now_ms + RECORD_MISSING_MS,
                    "it is missing while a manifest exists".to_owned(),
                )),
            ),
            Err(e) => (WindowRecord::default(), Some((now_ms + RECORD_MISSING_MS, e))),
        };
        Windows {
            boot_id: boot_id.to_owned(),
            record,
            blocked,
            due: opted(cfg).map(|o| o.interface.clone()).collect(),
            ..Windows::default()
        }
    }

    /// Why no window opens yet, and until when (`bootstrap_record_missing`).
    pub fn record_missing(&self, now_ms: u64) -> Option<(SystemTime, &str)> {
        self.blocked
            .as_ref()
            .filter(|(until, _)| *until > now_ms)
            .map(|(until, why)| (wall(*until, now_ms), why.as_str()))
    }

    /// When `interface` may open its next window, as `CLOCK_BOOTTIME`
    /// milliseconds; `None` at once.
    fn next_allowed(&self, interface: &str, now_ms: u64) -> Option<u64> {
        let mut at = None;
        if self.record.boot_id == self.boot_id
            && let Some(opened) = self.record.opened.get(interface)
            && now_ms < opened.saturating_add(ALLOWANCE_MS)
        {
            at = Some(opened.saturating_add(ALLOWANCE_MS));
        }
        if let Some((until, _)) = self.blocked.as_ref().filter(|(u, _)| *u > now_ms) {
            at = Some(at.map_or(*until, |a: u64| a.max(*until)));
        }
        at
    }

    fn close(&mut self, interface: &str, reason: BootstrapWindowReason, events: &mut Vec<NewEvent>) {
        if self.open.remove(interface).is_some() {
            tracing::info!(overlay = interface, ?reason, "DNS bootstrap window closed");
            events.push(event(interface, WindowState::Closed, None, Some(reason)));
        }
    }

    /// A reload from `old` to `new`: windows of overlays no longer opted in
    /// (or of a kill switch turned off) close; newly opted-in overlays (the
    /// option enabled, the kill switch turned on) are evaluated. An
    /// unchanged overlay is not.
    pub fn reload(&mut self, old: &Resolved, new: &Resolved) -> Vec<NewEvent> {
        let before: BTreeSet<&str> = opted(old).map(|o| o.interface.as_str()).collect();
        let after: BTreeSet<String> = opted(new).map(|o| o.interface.clone()).collect();
        let mut events = Vec::new();
        for i in self.open.keys().cloned().collect::<Vec<_>>() {
            if !after.contains(&i) {
                self.close(&i, BootstrapWindowReason::Config, &mut events);
            }
        }
        self.due.retain(|i| after.contains(i));
        self.expired.retain(|i, _| after.contains(i));
        self.due
            .extend(after.iter().filter(|i| !before.contains(i.as_str())).cloned());
        events
    }

    /// The pass at `now_ms`: the triggers from the overlays' `observed`
    /// state and the ready uplinks, the closings, and an opening to write
    /// (one at a time; `seq` numbers it).
    pub fn evaluate(
        &mut self,
        cfg: &Resolved,
        observed: &BTreeMap<String, Observed>,
        ready: &BTreeSet<UplinkId>,
        now_ms: u64,
        seq: impl FnOnce() -> u64,
    ) -> (Vec<NewEvent>, Option<Write>) {
        let mut events = Vec::new();
        let opted: BTreeMap<&str, UplinkId> = opted(cfg).map(|o| (o.interface.as_str(), o.id)).collect();
        // Closings: gone from the configuration, expired, able to start.
        for i in self.open.keys().cloned().collect::<Vec<_>>() {
            let reason = if !opted.contains_key(i.as_str()) {
                Some(BootstrapWindowReason::Config)
            } else if self.open[&i].deadline_ms <= now_ms {
                Some(BootstrapWindowReason::Expired)
            } else if observed.get(&i).is_some_and(|o| o.need == Need::Ready) {
                Some(BootstrapWindowReason::Complete)
            } else {
                None
            };
            if let Some(r) = reason {
                if r == BootstrapWindowReason::Expired {
                    let next_ms = self.next_allowed(&i, now_ms).unwrap_or(now_ms);
                    let wall = wall(next_ms, now_ms);
                    self.expired.insert(i.clone(), Expiry { next_ms, wall });
                }
                self.close(&i, r, &mut events);
            }
        }
        // An expiry lasts until the overlay can send (one peer with an
        // endpoint is enough: it is no longer waiting) or is no longer opted
        // in (or a window opens again, at its write).
        self.expired.retain(|i, _| {
            opted.contains_key(i.as_str()) && observed.get(i).is_some_and(|o| o.need != Need::Ready && !o.can_send)
        });
        // The wall clock stepped: the time named follows.
        for e in self.expired.values_mut() {
            let now = wall(e.next_ms, now_ms);
            let moved = now.duration_since(e.wall).unwrap_or_else(|d| d.duration());
            if moved > Duration::from_secs(1) {
                e.wall = now;
            }
        }
        // Triggers: an interface that appears, an uplink that becomes ready.
        let became_ready = ready.iter().any(|u| !self.ready.contains(u));
        for (i, o) in observed {
            let appeared = o.ifindex.is_some_and(|x| self.present.get(i) != Some(&x));
            if opted.contains_key(i.as_str()) && (appeared || became_ready) {
                self.due.insert(i.clone());
            }
        }
        self.present = observed
            .iter()
            .filter_map(|(i, o)| Some((i.clone(), o.ifindex?)))
            .collect();
        self.ready = ready.clone();
        self.due.retain(|i| opted.contains_key(i.as_str()));
        if self.writing.is_some() {
            return (events, None);
        }
        // Each due overlay is decided once its need is known.
        let mut write = None;
        for i in self.due.clone() {
            let Some(o) = observed.get(&i) else {
                self.due.remove(&i);
                continue;
            };
            match o.need {
                Need::Unknown if o.ifindex.is_some() => continue,
                Need::Bootstrap => {}
                _ => {
                    self.due.remove(&i);
                    continue;
                }
            }
            self.due.remove(&i);
            if self.open.contains_key(&i) {
                continue;
            }
            if let Some(next_ms) = self.next_allowed(&i, now_ms) {
                // Refused by the limit while it waits (after a restart, an
                // interface that appears again too early), every line
                // unready included: no window until then, as after an
                // expiry.
                if !o.can_send {
                    self.expired.entry(i.clone()).or_insert_with(|| Expiry {
                        next_ms,
                        wall: wall(next_ms, now_ms),
                    });
                }
                continue;
            }
            // A ready line is what an opening needs; one becoming ready
            // makes the overlay due again.
            if ready.is_empty() {
                continue;
            }
            let Some(ifindex) = o.ifindex else { continue };
            let mut record = self.record.clone();
            if record.boot_id != self.boot_id {
                record = WindowRecord {
                    boot_id: self.boot_id.clone(),
                    opened: BTreeMap::new(),
                };
            }
            record.opened.insert(i.clone(), now_ms);
            let seq = seq();
            self.writing = Some(Writing {
                seq,
                interface: i.clone(),
                opened_ms: now_ms,
                digest: cfg.digest.clone(),
                ifindex,
                record: record.clone(),
            });
            write = Some(Write { seq, record });
            break;
        }
        (events, write)
    }

    /// The record's write `seq` was not taken (a full persistence lane):
    /// nothing was written, the allowance is unconsumed, and the overlay
    /// is due again at the next pass (PK9-F47).
    pub fn requeue(&mut self, seq: u64) {
        if let Some(w) = self.writing.take_if(|w| w.seq == seq) {
            self.due.insert(w.interface);
        }
    }

    /// The record's write for opening `seq` completed: on success the
    /// allowance is consumed and the window opens if what it was decided on
    /// still holds (PK9-D12); a failure opens nothing.
    pub fn written(
        &mut self,
        seq: u64,
        result: Result<(), String>,
        cfg: &Resolved,
        observed: &BTreeMap<String, Observed>,
        ready: &BTreeSet<UplinkId>,
        now_ms: u64,
    ) -> Vec<NewEvent> {
        let Some(w) = self.writing.take_if(|w| w.seq == seq) else {
            return Vec::new();
        };
        if let Err(e) = result {
            tracing::warn!(
                overlay = w.interface,
                "the window record could not be written, so the DNS bootstrap window does not open: {e}"
            );
            return Vec::new();
        }
        self.record = w.record;
        // The allowance is consumed even if the window does not open: an
        // expiry names the new deadline.
        if let Some(e) = self.expired.get_mut(&w.interface) {
            e.next_ms = w.opened_ms.saturating_add(ALLOWANCE_MS);
            e.wall = wall(e.next_ms, now_ms);
        }
        let id = opted(cfg).find(|o| o.interface == w.interface).map(|o| o.id);
        let still = observed
            .get(&w.interface)
            .is_some_and(|o| o.ifindex == Some(w.ifindex) && o.need == Need::Bootstrap);
        let Some(id) = id.filter(|_| cfg.digest == w.digest && still && !ready.is_empty()) else {
            tracing::info!(
                overlay = w.interface,
                "DNS bootstrap window not opened: its conditions changed while the record was written"
            );
            // Decided again at the next pass: still waiting, the limit
            // refuses it there and the warning names the new time (a reload
            // in between evaluates only newly opted-in overlays).
            self.due.insert(w.interface);
            return Vec::new();
        };
        let deadline_ms = w.opened_ms + LENGTH_MS;
        if deadline_ms <= now_ms {
            self.due.insert(w.interface);
            return Vec::new();
        }
        let end = rfc3339(wall(deadline_ms, now_ms));
        tracing::info!(overlay = w.interface, until = end, "DNS bootstrap window open");
        self.expired.remove(&w.interface);
        self.open.insert(w.interface.clone(), Open { id, deadline_ms });
        vec![event(&w.interface, WindowState::Open, Some(end), None)]
    }

    /// A clean stop: every window closes.
    pub fn stop(&mut self) -> Vec<NewEvent> {
        let mut events = Vec::new();
        for i in self.open.keys().cloned().collect::<Vec<_>>() {
            self.close(&i, BootstrapWindowReason::Stopped, &mut events);
        }
        events
    }

    /// The open windows, for the table (FR-KS-10).
    pub fn windows(&self) -> Vec<Window> {
        self.open
            .values()
            .map(|o| Window {
                kind: WindowKind::Bootstrap(o.id),
                timeout_ms: LENGTH_MS,
                deadline_ms: o.deadline_ms,
            })
            .collect()
    }

    /// The overlays whose last window expired while they could not start,
    /// or whose opening the limit refused while they waited, none open
    /// since, with when the next window may open (FR-ROUTE-7's
    /// warning under the kill switch); none while another overlay's window
    /// keeps the host-wide exception open, which lets their lookups out too.
    pub fn expired(&self) -> BTreeMap<String, SystemTime> {
        if !self.open.is_empty() {
            return BTreeMap::new();
        }
        self.expired.iter().map(|(i, e)| (i.clone(), e.wall)).collect()
    }

    /// The overlays whose device is read once a second.
    pub fn polled(&self) -> BTreeSet<String> {
        self.open.keys().cloned().collect()
    }

    /// The next deadline, as `CLOCK_BOOTTIME` milliseconds.
    pub fn next_deadline(&self) -> Option<u64> {
        self.open.values().map(|o| o.deadline_ms).min()
    }

    /// FR-API-6's windows of the opted-in overlays.
    pub fn status(&self, cfg: &Resolved, now_ms: u64) -> Vec<WindowStatus> {
        opted(cfg)
            .map(|o| match self.open.get(&o.interface) {
                Some(w) => WindowStatus {
                    overlay: o.interface.clone(),
                    state: "open",
                    until: Some(rfc3339(wall(w.deadline_ms, now_ms))),
                    next_allowed: None,
                },
                None => WindowStatus {
                    overlay: o.interface.clone(),
                    state: "closed",
                    until: None,
                    // After an expiry, the time its warning names.
                    next_allowed: (self.expired.get(&o.interface))
                        .filter(|e| now_ms < e.next_ms)
                        .map(|e| rfc3339(e.wall))
                        .or_else(|| {
                            self.next_allowed(&o.interface, now_ms)
                                .map(|at| rfc3339(wall(at, now_ms)))
                        }),
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
