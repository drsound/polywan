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
use crate::events::{EventBody, NewEvent};
use crate::model::{Family, UplinkId};
use crate::netlink::msg::ObservedRoute;
use crate::netlink::wireguard::{self, ReadError};
use crate::plan::{Layout, OverlayInput};
use crate::system::System;

/// How long a refusal of a present interface lasts before its finding.
pub const GRACE: Duration = Duration::from_millis(500);

/// How often a derived WireGuard overlay is read while it waits for its
/// tunnel under the kill switch (design note 9 D3).
pub const TUNNEL_POLL: Duration = Duration::from_secs(5);

/// How often a device is read while its bootstrap window is open.
const FAST: Duration = crate::bootstrap::POLL;

/// How often an authorised WireGuard tunnel is read once it carried
/// traffic, for FR-KS-13's handshakes.
const WATCH_POLL: Duration = Duration::from_secs(10);

/// A handshake older than this, while the peers keep sending, does not
/// count (FR-KS-13).
const STALE: Duration = Duration::from_secs(180);

/// How long the peers send without a handshake before the overlay is
/// reported not connecting (FR-KS-13).
pub const NOT_CONNECTING: Duration = Duration::from_secs(30);

/// How long a failing peer may send nothing new before its observation
/// ends: two of the slower reads, since WireGuard retries an initiation
/// every 5 s with jitter and a read can fall between two of them.
const QUIET: Duration = Duration::from_secs(21);

/// The first retry of a failed read, doubling up to [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// A read for the WireGuard lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub seq: u64,
    pub interface: String,
    pub ifindex: u32,
    /// The device's incarnation as the tracker counts them: a completion
    /// of an earlier one is dropped (PK9-R3).
    pub incarnation: u64,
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
    /// Counts the device's incarnations: a deletion of its link starts a
    /// new one (PK9-R3; lost notifications only read it again, PK9-F34).
    incarnation: u64,
    /// When the last read completed.
    last: Option<Instant>,
    /// The link was deleted and no derivation has seen the view since:
    /// the overlay still carries the old index, whose read would fail and
    /// hold the new device's first read for a retry's delay.
    unseen: bool,
}

/// A derived overlay's transport under the kill switch.
#[derive(Debug)]
struct Tunnel {
    ifindex: u32,
    transport: (u32, u32),
    /// When its element was first seen applied (the authorisation, FR-KS-5).
    authorised: Option<SystemTime>,
    /// Each peer's received bytes at the last read since the
    /// authorisation; a growth on a peer seen twice means the tunnel
    /// carried traffic (PK9-R6).
    rx: BTreeMap<wireguard::PeerKey, u64>,
    /// Each peer's sent bytes at the last read: a growth means initiations
    /// (or data) keep leaving (FR-KS-13).
    tx: BTreeMap<wireguard::PeerKey, u64>,
    /// Per peer, since when it sends without a handshake since the
    /// authorisation (or its latest older than 180 s), and when it was last
    /// seen sending: a healthy peer does not hide another's failure
    /// (PK9-R16); and the last read on both clocks (a clock step resets the
    /// observation, PK9-D11).
    failing: BTreeMap<wireguard::PeerKey, (Instant, Instant)>,
    /// Every peer's current endpoint (FR-KS-13's line, design note 10 D13:
    /// the transport's entries name a line only when all leave through
    /// it, PK10-R11).
    endpoints: BTreeSet<std::net::SocketAddr>,
    read_at: Option<(Instant, SystemTime)>,
    up: bool,
    /// A WireGuard tunnel, whose traffic the reads show (Tailscale's state
    /// is tailscaled's to report, package 9c).
    wireguard: bool,
}

impl Tunnel {
    fn new(ifindex: u32, transport: (u32, u32), wireguard: bool) -> Tunnel {
        Tunnel {
            ifindex,
            transport,
            authorised: None,
            rx: BTreeMap::new(),
            tx: BTreeMap::new(),
            failing: BTreeMap::new(),
            endpoints: BTreeSet::new(),
            read_at: None,
            up: false,
            wireguard,
        }
    }

    /// Since when its earliest failing peer has been failing.
    fn failing_since(&self) -> Option<Instant> {
        self.failing.values().map(|(since, _)| *since).min()
    }

    /// Authorised, its first traffic awaited.
    fn waiting(&self) -> bool {
        self.wireguard && self.authorised.is_some() && !self.up
    }
}

/// A complete read's peers: how many, and whether each has an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peers {
    pub count: usize,
    pub endpointed: bool,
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
    /// `derived`, `interface_absent` or `not_derived` (FR-API-6).
    pub derivation: &'static str,
    /// With `not_derived`: the finding that explains why, once reported
    /// (`null` while the interface is not read yet, or refused within the
    /// grace).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<Code>,
    /// The refusal's sub-reason (FR-API-8).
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
    /// The WireGuard devices present that no overlay declares, by name and
    /// index: their mark is read for FR-ROUTE-10's `wireguard_mark_in_field`
    /// (the first part of a dump only).
    undeclared: Vec<(String, u32)>,
    /// Since when each present overlay is refused, on both clocks (the
    /// finding's time stays the same across passes).
    refused: BTreeMap<String, (Instant, SystemTime)>,
    had_default: BTreeSet<(UplinkId, Family)>,
    tunnels: BTreeMap<String, Tunnel>,
    /// What the last complete read of each device showed of its peers, by
    /// the index it was read on (FR-KS-10).
    peers: BTreeMap<String, (u32, Peers)>,
    /// The devices read once a second (open bootstrap windows).
    fast: BTreeSet<String>,
    /// Since when each overlay is derived, on the wall clock (its
    /// derivation epoch, PK9-D20).
    derived: BTreeMap<String, SystemTime>,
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
    pub fn derive(&mut self, cfg: &Resolved, system: &System) {
        self.current = super::derive(cfg, system, &self.devices);
        for r in self.reads.values_mut() {
            r.unseen = false;
        }
        let configured: BTreeSet<&str> = cfg.overlays.iter().map(|o| o.interface.as_str()).collect();
        self.undeclared = undeclared(cfg, system);
        let kept = |i: &String| configured.contains(i.as_str()) || self.undeclared.iter().any(|(n, _)| n == i);
        self.devices.retain(|i, _| kept(i));
        self.reads.retain(|i, _| kept(i));
        self.peers.retain(|i, _| configured.contains(i.as_str()));
        // A device not read on its current incarnation, or whose reads
        // gave nothing yet (at startup too), is read, unless one is in
        // flight or waits for its retry (PK9-R1); with the kill switch on,
        // also a declared one whose peers were never read (read before the
        // first pass or while it was off: the bootstrap window needs them,
        // PK9-F50, PK9-F55).
        let peers = cfg.routing.overlay_kill_switch;
        let present = self
            .current
            .iter()
            .filter(|o| o.is_wireguard())
            .filter_map(|o| Some((o.interface.as_str(), o.ifindex?, peers)))
            .chain(self.undeclared.iter().map(|(n, i)| (n.as_str(), *i, false)));
        for (interface, i, peers) in present {
            let read = matches!(self.devices.get(interface), Some((at, Device::Read(_))) if *at == i);
            let unpeered = peers && !matches!(self.peers.get(interface), Some((at, _)) if *at == i);
            if !read || unpeered {
                let r = self.reads.entry(interface.to_owned()).or_default();
                if r.flight.is_none() && r.retry.is_none() {
                    r.wanted = true;
                }
            }
        }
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
    #[cfg(test)]
    pub fn touched(&mut self, interface: &str) {
        let r = self.reads.entry(interface.to_owned()).or_default();
        r.wanted = true;
        r.retry = None;
    }

    /// Marks a read owed for the overlays `which` selects.
    fn touch_where(&mut self, which: impl Fn(&Overlay) -> bool) {
        // A failing read keeps its backoff (PK9-F35).
        for o in self.current.iter().filter(|o| which(o)) {
            self.reads.entry(o.interface.clone()).or_default().wanted = true;
        }
    }

    /// Marks a read owed for the undeclared WireGuard devices `which`
    /// selects by name and index.
    fn touch_undeclared(&mut self, which: impl Fn(&str, u32) -> bool) {
        for (n, _) in self.undeclared.iter().filter(|(n, i)| which(n, *i)) {
            self.reads.entry(n.clone()).or_default().wanted = true;
        }
    }

    /// The link of `ifindex` was deleted: the overlays on it start a new
    /// incarnation, whose device is read again before it is derived
    /// (PK9-R3), once a derivation has found its new index. Lost
    /// notifications only read every device again: a reset would withdraw
    /// every working overlay for a recreation with a reused index
    /// (PK9-F34).
    pub fn new_incarnation(&mut self, ifindex: u32) {
        let names = self
            .current
            .iter()
            .filter(|o| o.ifindex == Some(ifindex))
            .map(|o| o.interface.clone())
            .chain(
                self.undeclared
                    .iter()
                    .filter(|(_, i)| *i == ifindex)
                    .map(|(n, _)| n.clone()),
            )
            .collect::<Vec<_>>();
        for name in names {
            self.devices.remove(&name);
            self.tunnels.remove(&name);
            self.peers.remove(&name);
            let r = self.reads.entry(name).or_default();
            r.incarnation += 1;
            r.flight = None;
            r.retry = None;
            r.poll = None;
            r.wanted = true;
            r.unseen = true;
        }
    }

    /// Every declared WireGuard overlay present is read again (a full
    /// reconciliation, D5).
    pub fn touch_all(&mut self) {
        self.touch_where(Overlay::is_wireguard);
        self.touch_undeclared(|_, _| true);
    }

    /// A route notification: the WireGuard overlays whose link it goes
    /// through, or whose derived table it is in, are read again (D5).
    pub fn touch_route(&mut self, r: &ObservedRoute) {
        if self.current.is_empty() {
            return;
        }
        self.touch_where(|o| {
            o.is_wireguard()
                && (o.ifindex.is_some_and(|i| r.nexthops.iter().any(|h| h.ifindex == i))
                    || o.outcome.derived().is_some_and(|d| d.table == r.table))
        });
    }

    /// A link notification of `ifindex` (by name or by the index last
    /// seen), or another program's rule (`None`): the WireGuard overlays it
    /// concerns are read again (D5, PK9-F14). A new incarnation is read
    /// once a derivation finds it unread.
    pub fn touch_link(&mut self, system: &System, ifindex: Option<u32>) {
        let name = ifindex.and_then(|i| system.links.get(&i)).map(|l| l.name.clone());
        self.touch_where(|o| {
            o.is_wireguard()
                && ifindex.is_none_or(|i| name.as_deref() == Some(o.interface.as_str()) || o.ifindex == Some(i))
        });
        // Another program's rule changes no undeclared device's mark.
        if let Some(i) = ifindex {
            self.touch_undeclared(|n, at| at == i || name.as_deref() == Some(n));
        }
    }

    /// The reads to start now: owed ones, failed ones due for their retry,
    /// tunnels due for their poll; `seq` numbers them.
    pub fn jobs(&mut self, now: Instant, kill_switch: bool, mut seq: impl FnMut() -> u64) -> Vec<Job> {
        let mut out = Vec::new();
        // The overlays' devices, with their peers under the kill switch;
        // the undeclared ones' first part only.
        let devices = self
            .current
            .iter()
            .filter_map(|o| Some((o.interface.clone(), o.ifindex?, kill_switch)))
            .chain(self.undeclared.iter().map(|(n, i)| (n.clone(), *i, false)))
            .collect::<Vec<_>>();
        for (interface, ifindex, peers) in devices {
            let Some(r) = self.reads.get_mut(&interface) else {
                continue;
            };
            if r.flight.is_some() || r.unseen {
                continue;
            }
            // An owed read and a poll wait for a failure's retry (PK9-F35,
            // PK9-R8).
            let retry_due = r.retry.is_none_or(|(at, _)| now >= at);
            let fast = self.fast.contains(&interface) && r.last.is_none_or(|l| now >= l + FAST);
            let due = retry_due && (r.wanted || r.retry.is_some() || fast || r.poll.is_some_and(|at| now >= at));
            if !due {
                continue;
            }
            r.wanted = false;
            r.poll = None;
            let s = seq();
            r.flight = Some(s);
            out.push(Job {
                seq: s,
                interface,
                ifindex,
                incarnation: r.incarnation,
                peers,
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

    /// A read completed; whether a pass is due: what the derivation reads
    /// changed, or the tunnel came up. A tunnel still awaited is polled
    /// again.
    pub fn completed(&mut self, job: &Job, result: Result<wireguard::Device, ReadError>, now: Instant) -> bool {
        let (interface, ifindex) = (job.interface.as_str(), job.ifindex);
        let Some(r) = self.reads.get_mut(interface) else {
            return false;
        };
        if r.flight != Some(job.seq) || r.incarnation != job.incarnation {
            return false;
        }
        r.flight = None;
        r.last = Some(now);
        let before = self.devices.get(interface).copied();
        let mut came_up = false;
        match result {
            Ok(d) => {
                r.retry = None;
                self.devices
                    .insert(interface.to_owned(), (ifindex, Device::Read(d.header)));
                if let Some(peers) = &d.peers {
                    let p = Peers {
                        count: peers.len(),
                        endpointed: peers.iter().all(|p| p.endpoint.is_some()),
                    };
                    if self.peers.insert(interface.to_owned(), (ifindex, p)) != Some((ifindex, p)) {
                        came_up = true;
                    }
                }
                if let (Some(t), Some(peers)) = (self.tunnels.get_mut(interface), d.peers)
                    && t.ifindex == ifindex
                    && let Some(at) = t.authorised
                {
                    let handshake = peers.iter().filter_map(|p| p.last_handshake).max();
                    // Per peer: a growth since its last read; new peers
                    // start their baseline, removed ones leave it, a reset
                    // starts it again.
                    let rx = std::mem::replace(&mut t.rx, peers.iter().map(|p| (p.key, p.rx_bytes)).collect());
                    let received = |p: &wireguard::Peer| rx.get(&p.key).is_some_and(|before| p.rx_bytes > *before);
                    let grew = peers.iter().any(received);
                    if !t.up && (handshake.is_some_and(|h| h > at) || grew) {
                        t.up = true;
                        came_up = true;
                    }
                    // FR-KS-13, per peer: sending without a handshake yet,
                    // or its latest older than 180 s, and receiving
                    // nothing; one made before the authorisation counts (a
                    // tunnel up before a restart of PolyWAN, PK9-F49).
                    let wall = SystemTime::now();
                    let stepped = t.read_at.is_some_and(|(m, w)| {
                        let mono = now.duration_since(m);
                        let real = wall.duration_since(w).unwrap_or_default();
                        mono.abs_diff(real) > Duration::from_secs(2) || wall < w
                    });
                    t.read_at = Some((now, wall));
                    let mut failing = BTreeMap::new();
                    for p in &peers {
                        let sent = t.tx.get(&p.key).is_some_and(|before| p.tx_bytes > *before);
                        let stale = p
                            .last_handshake
                            .is_none_or(|h| wall.duration_since(h).is_ok_and(|d| d > STALE));
                        if !stale || stepped || received(p) {
                            continue;
                        }
                        let before = t.failing.get(&p.key).copied();
                        match (sent, before) {
                            (true, _) => {
                                failing.insert(p.key, (before.map_or(now, |(since, _)| since), now));
                            }
                            // Nothing new since the last read: a read between
                            // two initiations, unless it lasts.
                            (false, Some((since, last))) if now.duration_since(last) <= QUIET => {
                                failing.insert(p.key, (since, last));
                            }
                            (false, _) => {}
                        }
                    }
                    t.endpoints = peers.iter().filter_map(|p| p.endpoint).collect();
                    t.failing = failing;
                    t.tx = peers.iter().map(|p| (p.key, p.tx_bytes)).collect();
                    if t.wireguard {
                        r.poll = Some(now + if t.waiting() { TUNNEL_POLL } else { WATCH_POLL });
                    }
                }
            }
            // The device is gone or is not WireGuard: the link
            // notification that follows tells which; meanwhile it is read
            // again after the retry's delay.
            Err(ReadError::Absent) => {
                let backoff = r.retry.map_or(RETRY_FIRST, |(_, b)| (b * 2).min(RETRY_MAX));
                r.retry = Some((now + backoff, backoff));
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
        came_up || self.devices.get(interface).copied() != before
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
        let configured: BTreeSet<&str> = cfg.overlays.iter().map(|o| o.interface.as_str()).collect();
        let ids: BTreeSet<UplinkId> = cfg.overlays.iter().map(|o| o.id).collect();
        self.refused.retain(|i, _| configured.contains(i.as_str()));
        self.had_default.retain(|(id, _)| ids.contains(id));
        self.tunnels.retain(|i, _| configured.contains(i.as_str()));
        self.derived.retain(|i, _| configured.contains(i.as_str()));
        let mut events = Vec::new();
        // An overlay removed while a finding about it was active: the
        // finding's end is its lifecycle event's (FR-EV-1), `new` absent.
        let removed: Vec<String> = self
            .published
            .keys()
            .filter(|i| !configured.contains(i.as_str()))
            .cloned()
            .collect();
        for i in removed {
            let old = self.published.remove(&i);
            let ended: crate::events::Substances = self
                .findings
                .iter()
                .filter(|f| f.object().name.as_str() == i)
                .map(|f| {
                    (
                        (f.code(), f.object().clone()),
                        (f.severity(), f.substance().into_owned()),
                    )
                })
                .collect();
            if ended.is_empty() {
                continue;
            }
            let mut e = NewEvent::new(
                EventBody::OverlayChanged {
                    old: old.and_then(|s| serde_json::to_value(s).ok()),
                    new: None,
                },
                format!("overlay {i}: no longer configured"),
            )
            .object(crate::doc::Object::new(ObjectKind::Overlay, &i));
            e.findings = crate::events::finding_changes(&ended, &crate::events::Substances::new());
            events.push(e);
        }
        let wall = SystemTime::now();
        let mut findings = Vec::new();
        let final_guard = *Layout::of(cfg).priorities().end();
        for o in &self.current {
            let i = &o.interface;
            for (f, offer) in &o.offers {
                if offer.default_route {
                    self.had_default.insert((o.id, *f));
                }
            }
            // The grace of a refusal, measured from the first refusal
            // whatever its reasons (PK9-D14).
            let since = match o.outcome {
                Outcome::Refused(..) => Some(*self.refused.entry(i.clone()).or_insert((now, wall))),
                _ => {
                    self.refused.remove(i);
                    None
                }
            };
            let reported = since.is_some_and(|(s, _)| now.duration_since(s) >= GRACE);
            if reported && let Some((summary, detail)) = super::message(o, cfg) {
                let at = since.expect("refused").1;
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
            if o.outcome.derived().is_some() {
                self.derived.entry(i.clone()).or_insert(wall);
            } else {
                self.derived.remove(i);
            }
            // The authorisation and the tunnel's first traffic (FR-KS-5).
            match (o.outcome.derived(), o.ifindex) {
                (Some(d), Some(ifindex)) if kill_switch => {
                    if self
                        .tunnels
                        .get(i)
                        .is_none_or(|t| t.ifindex != ifindex || t.transport != d.transport)
                    {
                        let wireguard = o.outcome.kind() == Some(Kind::WireGuard);
                        self.tunnels
                            .insert(i.clone(), Tunnel::new(ifindex, d.transport, wireguard));
                    }
                    let t = self.tunnels.get_mut(i).expect("inserted");
                    // The authorisation follows the applied table's element:
                    // lost (a missing table), the evidence starts again
                    // (PK9-R7).
                    if !authorised.contains(&d.transport) {
                        *t = Tunnel::new(ifindex, d.transport, t.wireguard);
                    } else if t.authorised.is_none() {
                        t.authorised = Some(wall);
                    }
                    // An authorised WireGuard tunnel is polled: often while
                    // awaited, then for FR-KS-13's handshakes.
                    let (polled, waiting) = (t.wireguard && t.authorised.is_some(), t.waiting());
                    let r = self.reads.entry(i.clone()).or_default();
                    if polled && r.poll.is_none() && r.flight.is_none() {
                        r.poll = Some(now + if waiting { TUNNEL_POLL } else { WATCH_POLL });
                    } else if !polled {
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
            // FR-EV-1, FR-API-7: the finding's appearance, end and material
            // change (another table or interface in the remedy) are reported.
            let substances = |fs: &[Finding]| -> crate::events::Substances {
                fs.iter()
                    .filter(|f| f.object().name.as_str() == i)
                    .map(|f| {
                        (
                            (f.code(), f.object().clone()),
                            (f.severity(), f.substance().into_owned()),
                        )
                    })
                    .collect()
            };
            let changes = crate::events::finding_changes(&substances(&self.findings), &substances(&findings));
            if self.published.get(i) != Some(&state) || !changes.is_empty() {
                let old = self.published.insert(i.clone(), state.clone());
                let mut e = NewEvent::new(
                    EventBody::OverlayChanged {
                        old: old.and_then(|s| serde_json::to_value(s).ok()),
                        new: serde_json::to_value(&state).ok(),
                    },
                    event_message(i, &state),
                )
                .object(crate::doc::Object::new(ObjectKind::Overlay, i));
                e.findings = changes;
                events.push(e);
            }
        }
        let changed = findings != self.findings;
        self.findings = findings;
        (events, changed)
    }

    /// The published state of a derived overlay.
    fn state_of(&self, cfg: &Resolved, o: &Overlay, reported: bool) -> Published {
        let (derivation, finding, reason) = match &o.outcome {
            Outcome::Derived(..) => ("derived", None, None),
            Outcome::Absent => ("interface_absent", None, None),
            Outcome::Waiting => ("not_derived", None, None),
            Outcome::Refused(_, r) if reported => ("not_derived", Some(Code::OverlayNotDerived), Some(r.reason())),
            Outcome::Refused(_, r) => ("not_derived", None, Some(r.reason())),
        };
        let d = o.outcome.derived();
        Published {
            derivation,
            finding,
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
                    } else if self.had_default.contains(&(o.id, f)) {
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
            Some(t) if t.waiting() => Some("waiting_for_tunnel"),
            Some(_) => None,
        }
    }

    /// What the last complete read of the device on `interface`, still on
    /// index `ifindex`, showed of its peers.
    pub fn peers(&self, interface: &str, ifindex: u32) -> Option<Peers> {
        self.peers
            .get(interface)
            .filter(|(i, _)| *i == ifindex)
            .map(|(_, p)| *p)
    }

    /// The derived WireGuard overlays whose peers have sent without a
    /// handshake for 30 s since their transport was authorised (FR-KS-13),
    /// with where their transport tries to go.
    pub fn not_connecting(&self, now: Instant) -> Vec<NotConnecting> {
        self.tunnels
            .iter()
            .filter(|(_, t)| {
                t.failing_since()
                    .is_some_and(|s| now.duration_since(s) >= NOT_CONNECTING)
            })
            .map(|(i, t)| NotConnecting {
                interface: i.clone(),
                listen_port: match self.devices.get(i) {
                    Some((at, Device::Read(h))) if *at == t.ifindex => Some(h.listen_port),
                    _ => None,
                },
                endpoints: t.endpoints.iter().copied().collect(),
            })
            .collect()
    }

    /// The declared overlay that is Tailscale's: recognised as such, or else
    /// the one `tun` device tailscaled may be starting on; never one that is
    /// absent.
    pub fn tailscale(&self) -> Option<&Overlay> {
        self.current
            .iter()
            .find(|o| o.outcome.kind() == Some(Kind::Tailscale))
            .or_else(|| {
                let mut starting = self.current.iter().filter(|o| o.maybe_starting());
                match (starting.next(), starting.next()) {
                    (Some(o), None) => Some(o),
                    _ => None,
                }
            })
    }

    /// The marks of the declared overlays' own traffic, `(interface, value,
    /// mask)`: derived transports, a WireGuard device's mark before its
    /// derivation, tailscaled's own (S6a) unless the field holds its byte.
    pub fn own_marks(&self, field: u32) -> Vec<(String, u32, u32)> {
        let outside = !field;
        let mut out = Vec::new();
        for o in &self.current {
            if let Some(d) = o.outcome.derived() {
                out.push((o.interface.clone(), d.transport.0, d.transport.1));
            }
            if let Some((_, Device::Read(h))) = self.devices.get(&o.interface)
                && h.fwmark & outside != 0
            {
                out.push((o.interface.clone(), h.fwmark & outside, outside));
            }
        }
        if let Some(o) = self.tailscale()
            && super::TAILSCALE_MASK & field == 0
        {
            out.push((o.interface.clone(), super::TAILSCALE_MARK, super::TAILSCALE_MASK));
        }
        out
    }

    /// Since when the overlay on `interface` is derived.
    pub fn derived_since(&self, interface: &str) -> Option<SystemTime> {
        self.derived.get(interface).copied()
    }

    /// The devices to read once a second.
    pub fn poll_fast(&mut self, interfaces: BTreeSet<String>) {
        self.fast = interfaces;
    }

    /// When a read's retry or poll, or a refusal's grace, is due.
    pub fn next_wake(&self) -> Option<Instant> {
        let reads = self
            .reads
            .iter()
            .filter(|(_, r)| r.flight.is_none())
            // A failure's retry comes first: an owed read or a poll waits
            // for it.
            .filter_map(|(i, r)| {
                let fast = self.fast.contains(i).then(|| r.last.map(|l| l + FAST)).flatten();
                r.retry
                    .map(|(at, _)| at)
                    .or_else(|| [r.poll, fast].into_iter().flatten().min())
            });
        let graces = self
            .refused
            .iter()
            .filter(|(i, _)| !self.findings.iter().any(|f| f.object().name.as_str() == i.as_str()))
            .map(|(_, (s, _))| *s + GRACE);
        let connecting = self
            .tunnels
            .values()
            .filter_map(|t| t.failing_since().map(|s| s + NOT_CONNECTING))
            .filter(|at| *at > Instant::now());
        reads.chain(graces).chain(connecting).min()
    }
}

/// A not-connecting overlay and where its transport tries to go: the
/// device's listen port, when read on its current index, and its failing
/// peers' endpoints (design note 10 D13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotConnecting {
    pub interface: String,
    pub listen_port: Option<u16>,
    pub endpoints: Vec<std::net::SocketAddr>,
}

/// `overlay_not_connecting`'s summary and detail for `overlay` (FR-KS-13),
/// naming `line` when the transport's connections leave through it alone.
pub fn not_connecting_texts(overlay: &str, line: Option<&str>) -> (String, String) {
    match line {
        Some(l) => (
            format!("{overlay} is not connecting through {l}: a login page on that network may block it"),
            format!(
                "{} Why: {overlay} is trying to connect through {l} without success; a login page would block it, and with the kill switch on NetworkManager cannot detect one.",
                crate::tailscale::portal_hint(Some(l))
            ),
        ),
        None => (
            format!("{overlay} is not connecting: a login page on the network may block it"),
            format!(
                "{} Why: {overlay} is trying to connect through the network you are on without success; a login page would block it, and with the kill switch on NetworkManager cannot detect one.",
                crate::tailscale::portal_hint(None)
            ),
        ),
    }
}

/// The WireGuard devices present that no overlay declares.
pub fn undeclared(cfg: &Resolved, system: &System) -> Vec<(String, u32)> {
    system
        .links
        .values()
        .filter(|l| l.is_wireguard() && !cfg.overlays.iter().any(|o| o.interface == l.name))
        .map(|l| (l.name.clone(), l.index))
        .collect()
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
