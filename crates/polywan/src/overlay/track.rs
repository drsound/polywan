//! The State's bookkeeping of the overlays (design note 9 D3, D5, D6, as
//! amended in rounds 1 and 2): the WireGuard reads to request, coalesced
//! per device (one in flight, one more owed when asked meanwhile), their
//! results by device incarnation, and what lasts across passes: the
//! default-route history since the start, the refusal's grace (only the
//! finding waits 500 ms, PK9-D14), the transport's authorisation and the
//! tunnel's first traffic under the kill switch (FR-KS-5), the published
//! state and its `overlay_changed` events.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;

use super::{Coverage, Device, Devices, Kind, Outcome, Overlay, Refusal};
use crate::config::Resolved;
use crate::doc::finding::logged;
use crate::doc::{Code, Finding, ObjectKind, Severity};
use crate::events::{EventBody, FindingChange, NewEvent};
use crate::model::Family;
use crate::netlink::wireguard::{self, ReadError};
use crate::plan::{Layout, OverlayInput};
use crate::system::System;

/// How long a refusal of a present interface lasts before its finding.
pub const GRACE: Duration = Duration::from_millis(500);

/// How often a derived WireGuard overlay is read while it waits for its
/// tunnel under the kill switch (design note 9 D3).
pub const TUNNEL_POLL: Duration = Duration::from_secs(5);

/// The first retry of a failed read, doubling up to [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// A read for the WireGuard lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub seq: u64,
    pub interface: String,
    pub ifindex: u32,
    /// The peers too (the dump completes); otherwise the first part only.
    pub peers: bool,
}

#[derive(Debug, Default)]
struct Read {
    /// The sequence number of the read in flight.
    flight: Option<u64>,
    /// A read is owed: asked for while none was in flight, or while one
    /// was (it follows the completion).
    wanted: bool,
    /// After a failure: when to try again, and the backoff.
    retry: Option<(Instant, Duration)>,
    /// The next poll of a tunnel awaited.
    poll: Option<Instant>,
}

/// A derived overlay's transport under the kill switch.
#[derive(Debug)]
struct Tunnel {
    ifindex: u32,
    transport: (u32, u32),
    /// When its element was first seen applied (the authorisation, FR-KS-5).
    authorised: Option<SystemTime>,
    /// The peers' received bytes at the first read after the
    /// authorisation; a growth means the tunnel carried traffic.
    rx: Option<u64>,
    up: bool,
}

/// FR-API-6's state of an overlay in a family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FamilyState {
    pub coverage: &'static str,
    /// `present`, `never_present` (since the daemon started) or `withdrawn`.
    pub default_route: &'static str,
}

/// What `overlay_changed` reports and the status shows of an overlay
/// (FR-EV-1, FR-API-6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Published {
    /// `derived`, `interface_absent`, `pending` (not read yet, or refused
    /// within the grace) or `not_derived`.
    pub derivation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    pub families: BTreeMap<&'static str, FamilyState>,
}

/// The overlays as the State tracks them.
#[derive(Debug, Default)]
pub struct Tracker {
    /// What the WireGuard reads gave, by interface.
    pub devices: Devices,
    reads: BTreeMap<String, Read>,
    /// The overlays of the last derivation, in declaration order.
    pub current: Vec<Overlay>,
    /// Since when each present overlay is refused.
    refused: BTreeMap<String, Instant>,
    had_default: BTreeSet<(String, Family)>,
    tunnels: BTreeMap<String, Tunnel>,
    published: BTreeMap<String, Published>,
    /// The `overlay_not_derived` findings.
    pub findings: Vec<Finding>,
}

impl Tracker {
    /// Starts with the devices read before the first pass.
    pub fn new(devices: Devices) -> Tracker {
        Tracker {
            devices,
            ..Tracker::default()
        }
    }

    /// Derives every overlay from the view (the producers' snapshot of a
    /// pass, PK9-D13) and asks for the reads it lacks: a WireGuard device
    /// not read on its current incarnation.
    pub fn derive(&mut self, cfg: &Resolved, system: &System) -> &[Overlay] {
        self.current = super::derive(cfg, system, &self.devices);
        let configured: BTreeSet<&str> = cfg.overlays.iter().map(|o| o.interface.as_str()).collect();
        self.devices.retain(|i, _| configured.contains(i.as_str()));
        self.reads.retain(|i, _| configured.contains(i.as_str()));
        for o in &self.current {
            if let (Some(i), Some(l)) = (o.ifindex, system.link_by_name(&o.interface))
                && l.is_wireguard()
                && self.devices.get(&o.interface).is_none_or(|(at, _)| *at != i)
            {
                let r = self.reads.entry(o.interface.clone()).or_default();
                if r.flight.is_none() && r.retry.is_none() {
                    r.wanted = true;
                }
            }
        }
        &self.current
    }

    /// The planner's overlays (FR-ROUTE-7).
    pub fn inputs(&self) -> Vec<OverlayInput> {
        self.current
            .iter()
            .map(|o| OverlayInput {
                id: o.id,
                derived: o.outcome.derived(),
            })
            .collect()
    }

    /// The derived transport selectors.
    pub fn transports(&self) -> BTreeSet<(u32, u32)> {
        self.current
            .iter()
            .filter_map(|o| o.outcome.derived().map(|d| d.transport))
            .collect()
    }

    /// A notification concerns the WireGuard overlay on `interface`: a
    /// read is owed (D5).
    pub fn touched(&mut self, interface: &str) {
        let r = self.reads.entry(interface.to_owned()).or_default();
        r.wanted = true;
        r.retry = None;
    }

    /// Every declared WireGuard overlay present is read again (a full
    /// reconciliation, D5).
    pub fn touch_all(&mut self, system: &System) {
        let present: Vec<String> = self
            .current
            .iter()
            .filter(|o| system.link_by_name(&o.interface).is_some_and(|l| l.is_wireguard()))
            .map(|o| o.interface.clone())
            .collect();
        for i in present {
            self.touched(&i);
        }
    }

    /// The interfaces of the WireGuard overlays a route notification
    /// concerns: one through their link, or of their derived table.
    pub fn concerned_by_route(&self, table: u32, ifindexes: &[u32]) -> Vec<String> {
        self.current
            .iter()
            .filter(|o| {
                o.ifindex.is_some_and(|i| ifindexes.contains(&i))
                    || o.outcome.derived().is_some_and(|d| d.table == table)
            })
            .filter(|o| self.is_wireguard(o))
            .map(|o| o.interface.clone())
            .collect()
    }

    /// The WireGuard overlays present (a rule notification concerns them
    /// all, D5) or on the link of `ifindex` (by name or by the index last
    /// seen).
    pub fn concerned_by_link(&self, system: &System, ifindex: Option<u32>) -> Vec<String> {
        let name = ifindex.and_then(|i| system.links.get(&i)).map(|l| l.name.as_str());
        self.current
            .iter()
            .filter(|o| match ifindex {
                None => self.is_wireguard(o),
                Some(i) => name == Some(o.interface.as_str()) || o.ifindex == Some(i),
            })
            .map(|o| o.interface.clone())
            .collect()
    }

    /// The tables, in both families, of the routes through `ifindex` and
    /// of the overlays on it: re-read after a change of its link.
    pub fn tables_of(&self, system: &System, ifindex: u32) -> BTreeSet<(Family, u32)> {
        let mut out: BTreeSet<(Family, u32)> = system
            .routes
            .values()
            .filter(|r| r.nexthops.iter().any(|h| h.ifindex == ifindex))
            .map(|r| (r.family, r.table))
            .collect();
        for o in self.current.iter().filter(|o| o.ifindex == Some(ifindex)) {
            if let Some(d) = o.outcome.derived() {
                out.extend(Family::ALL.into_iter().map(|f| (f, d.table)));
            }
        }
        out
    }

    fn is_wireguard(&self, o: &Overlay) -> bool {
        o.outcome.kind() == Some(Kind::WireGuard)
            || matches!(o.outcome, Outcome::Waiting)
            || self.devices.contains_key(&o.interface)
    }

    /// The reads to start now: owed ones, failed ones due for their retry,
    /// tunnels due for their poll; `seq` numbers them.
    pub fn jobs(&mut self, now: Instant, kill_switch: bool, mut seq: impl FnMut() -> u64) -> Vec<Job> {
        let mut out = Vec::new();
        for o in &self.current {
            let Some(ifindex) = o.ifindex else { continue };
            let Some(r) = self.reads.get_mut(&o.interface) else {
                continue;
            };
            if r.flight.is_some() {
                continue;
            }
            let due = r.wanted || r.retry.is_some_and(|(at, _)| now >= at) || r.poll.is_some_and(|at| now >= at);
            if !due {
                continue;
            }
            r.wanted = false;
            r.poll = None;
            let s = seq();
            r.flight = Some(s);
            out.push(Job {
                seq: s,
                interface: o.interface.clone(),
                ifindex,
                peers: kill_switch,
            });
        }
        out
    }

    /// A read the lane could not queue: owed again.
    pub fn unsent(&mut self, job: &Job) {
        if let Some(r) = self.reads.get_mut(&job.interface)
            && r.flight == Some(job.seq)
        {
            r.flight = None;
            r.wanted = true;
        }
    }

    /// A read completed; whether what the derivation reads changed.
    pub fn completed(
        &mut self,
        seq: u64,
        interface: &str,
        ifindex: u32,
        result: Result<wireguard::Device, ReadError>,
        now: Instant,
    ) -> bool {
        let Some(r) = self.reads.get_mut(interface) else {
            return false;
        };
        if r.flight != Some(seq) {
            return false;
        }
        r.flight = None;
        let before = self.devices.get(interface).copied();
        match result {
            Ok(d) => {
                r.retry = None;
                self.devices
                    .insert(interface.to_owned(), (ifindex, Device::Read(d.header)));
                if let (Some(t), Some(peers)) = (self.tunnels.get_mut(interface), d.peers)
                    && t.ifindex == ifindex
                    && let Some(at) = t.authorised
                {
                    let rx: u64 = peers.iter().map(|p| p.rx_bytes).sum();
                    let handshake = peers.iter().filter_map(|p| p.last_handshake).max();
                    if handshake.is_some_and(|h| h > at) || t.rx.is_some_and(|base| rx > base) {
                        t.up = true;
                    }
                    t.rx.get_or_insert(rx);
                }
            }
            // The device is gone or is not WireGuard: the link
            // notification that follows tells which.
            Err(ReadError::Absent) => {
                r.retry = None;
                self.devices.insert(interface.to_owned(), (ifindex, Device::Unread));
            }
            Err(e) => {
                tracing::warn!(overlay = interface, "reading the WireGuard device: {e}");
                let backoff = r.retry.map_or(RETRY_FIRST, |(_, b)| (b * 2).min(RETRY_MAX));
                r.retry = Some((now + backoff, backoff));
                // A failed read never replaces what one on the same
                // incarnation gave.
                if !matches!(before, Some((i, Device::Read(_))) if i == ifindex) {
                    self.devices.insert(interface.to_owned(), (ifindex, Device::Unreadable));
                }
            }
        }
        self.devices.get(interface).copied() != before
    }

    /// Updates what lasts across passes from the last derivation and the
    /// transports whose elements the applied table holds (`authorised`);
    /// returns the events of what changed, and whether the findings did.
    pub fn observe(
        &mut self,
        cfg: &Resolved,
        now: Instant,
        authorised: &BTreeSet<(u32, u32)>,
    ) -> (Vec<NewEvent>, bool) {
        let kill_switch = cfg.routing.overlay_kill_switch;
        let configured: BTreeSet<String> = cfg.overlays.iter().map(|o| o.interface.clone()).collect();
        self.refused.retain(|i, _| configured.contains(i));
        self.had_default.retain(|(i, _)| configured.contains(i));
        self.tunnels.retain(|i, _| configured.contains(i));
        self.published.retain(|i, _| configured.contains(i));
        let wall = SystemTime::now();
        let mut events = Vec::new();
        let mut findings = Vec::new();
        let final_guard = Layout::of(cfg).priority_base + crate::plan::Layout::PRIORITY_SPAN;
        for o in &self.current {
            let i = &o.interface;
            for (f, offer) in &o.offers {
                if offer.default_route {
                    self.had_default.insert((i.clone(), *f));
                }
            }
            // The grace of a refusal, measured from the first refusal
            // whatever its reasons (PK9-D14).
            let since = match o.outcome {
                Outcome::Refused(..) => Some(*self.refused.entry(i.clone()).or_insert(now)),
                _ => {
                    self.refused.remove(i);
                    None
                }
            };
            let reported = since.is_some_and(|s| now.duration_since(s) >= GRACE);
            if reported && let Some((summary, detail)) = super::message(o, cfg) {
                let at = wall - now.duration_since(since.expect("refused"));
                let mut f = Finding::new(
                    Code::OverlayNotDerived,
                    Severity::Degraded,
                    crate::doc::Object::new(ObjectKind::Overlay, i),
                    summary,
                    detail,
                    crate::events::rfc3339(at),
                );
                if let Outcome::Refused(_, Refusal::AutomaticMode { priority }) = o.outcome
                    && priority > final_guard
                {
                    f = f.map(|f| f.related([Code::ForeignRuleAfterGuard]));
                }
                findings.extend(logged(f));
            }
            // The authorisation and the tunnel's first traffic (FR-KS-5).
            match (o.outcome.derived(), o.ifindex) {
                (Some(d), Some(ifindex)) if kill_switch => {
                    let t = self.tunnels.entry(i.clone()).or_insert(Tunnel {
                        ifindex,
                        transport: d.transport,
                        authorised: None,
                        rx: None,
                        up: false,
                    });
                    if t.ifindex != ifindex || t.transport != d.transport {
                        *t = Tunnel {
                            ifindex,
                            transport: d.transport,
                            authorised: None,
                            rx: None,
                            up: false,
                        };
                    }
                    if t.authorised.is_none() && authorised.contains(&d.transport) {
                        t.authorised = Some(wall);
                    }
                    // A WireGuard tunnel awaited is polled; Tailscale's
                    // state is tailscaled's to report (package 9c).
                    let waiting = t.authorised.is_some() && !t.up && o.outcome.kind() == Some(Kind::WireGuard);
                    let r = self.reads.entry(i.clone()).or_default();
                    if waiting && r.poll.is_none() && r.flight.is_none() {
                        r.poll = Some(now + TUNNEL_POLL);
                    } else if !waiting {
                        r.poll = None;
                    }
                }
                _ => {
                    self.tunnels.remove(i);
                    if let Some(r) = self.reads.get_mut(i) {
                        r.poll = None;
                    }
                }
            }
            let state = self.state_of(cfg, o, reported);
            let old_finding = self.findings.iter().any(|f| f.object().name.as_str() == i);
            let new_finding = findings.iter().any(|f: &Finding| f.object().name.as_str() == i);
            if self.published.get(i) != Some(&state) || old_finding != new_finding {
                let old = self.published.insert(i.clone(), state.clone());
                let mut e = NewEvent::new(
                    EventBody::OverlayChanged {
                        old: old.and_then(|s| serde_json::to_value(s).ok()),
                        new: serde_json::to_value(&state).ok(),
                    },
                    event_message(i, &state),
                )
                .object(crate::doc::Object::new(ObjectKind::Overlay, i));
                if old_finding != new_finding {
                    e.findings.push(FindingChange {
                        code: Code::OverlayNotDerived,
                        object: crate::doc::Object::new(ObjectKind::Overlay, i),
                        old: old_finding.then_some(Severity::Degraded),
                        new: new_finding.then_some(Severity::Degraded),
                    });
                }
                events.push(e);
            }
        }
        let changed = findings != self.findings;
        self.findings = findings;
        (events, changed)
    }

    /// The published state of a derived overlay.
    fn state_of(&self, cfg: &Resolved, o: &Overlay, reported: bool) -> Published {
        let (derivation, reason) = match &o.outcome {
            Outcome::Derived(..) => ("derived", None),
            Outcome::Absent => ("interface_absent", None),
            Outcome::Waiting => ("pending", None),
            Outcome::Refused(_, r) if reported => ("not_derived", Some(r.reason())),
            Outcome::Refused(_, r) => ("pending", Some(r.reason())),
        };
        let d = o.outcome.derived();
        Published {
            derivation,
            reason,
            selector: d.map(|d| format!("{:#x}/{:#010x}", d.transport.0, d.transport.1)),
            table: d.map(|d| d.table),
            families: Family::ALL
                .into_iter()
                .filter(|f| cfg.manages(*f))
                .map(|f| {
                    let offer = o.offers.get(&f);
                    let default_route = if offer.is_some_and(|o| o.default_route) {
                        "present"
                    } else if self.had_default.contains(&(o.interface.clone(), f)) {
                        "withdrawn"
                    } else {
                        "never_present"
                    };
                    (
                        f.key(),
                        FamilyState {
                            coverage: offer.map_or(Coverage::None, |o| o.coverage).as_str(),
                            default_route,
                        },
                    )
                })
                .collect(),
        }
    }

    /// The published state of the overlay on `interface`.
    pub fn published(&self, interface: &str) -> Option<&Published> {
        self.published.get(interface)
    }

    /// FR-KS-5's waiting state of the overlay on `interface` while the
    /// kill switch is on: `waiting_for_derivation` until its transport's
    /// element is applied, `waiting_for_tunnel` until a WireGuard tunnel
    /// first carries traffic after that.
    pub fn waiting(&self, cfg: &Resolved, interface: &str) -> Option<&'static str> {
        if !cfg.routing.overlay_kill_switch {
            return None;
        }
        match self.tunnels.get(interface) {
            None | Some(Tunnel { authorised: None, .. }) => Some("waiting_for_derivation"),
            Some(t)
                if !t.up
                    && self
                        .current
                        .iter()
                        .any(|o| o.interface == interface && o.outcome.kind() == Some(Kind::WireGuard)) =>
            {
                Some("waiting_for_tunnel")
            }
            Some(_) => None,
        }
    }

    /// When a read's retry or poll, or a refusal's grace, is due.
    pub fn next_wake(&self) -> Option<Instant> {
        let reads = self
            .reads
            .values()
            .filter(|r| r.flight.is_none())
            .flat_map(|r| r.retry.map(|(at, _)| at).into_iter().chain(r.poll));
        let graces = self
            .refused
            .iter()
            .filter(|(i, _)| !self.findings.iter().any(|f| f.object().name.as_str() == i.as_str()))
            .map(|(_, s)| *s + GRACE);
        reads.chain(graces).min()
    }
}

/// `overlay_changed`'s message.
fn event_message(interface: &str, s: &Published) -> String {
    let mut m = format!("overlay {interface}: {}", s.derivation);
    if let Some(r) = s.reason {
        m += &format!(" ({r})");
    }
    if let (Some(sel), Some(t)) = (&s.selector, s.table) {
        m += &format!(", transport {sel}, table {t}");
    }
    for (f, st) in &s.families {
        m += &format!("; {f} {} (default route {})", st.coverage, st.default_route);
    }
    m
}

#[cfg(test)]
mod tests;
