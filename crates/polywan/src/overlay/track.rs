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

impl Read {
    /// A failure: tried again after the backoff, from [`RETRY_FIRST`]
    /// doubling up to [`RETRY_MAX`].
    fn back_off(&mut self, now: Instant) {
        let backoff = self.retry.map_or(RETRY_FIRST, |(_, b)| (b * 2).min(RETRY_MAX));
        self.retry = Some((now + backoff, backoff));
    }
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

/// What the last complete read of each declared WireGuard device showed of
/// its peers, by interface, with the index it was read on.
pub type PeerReads = BTreeMap<String, (u32, Peers)>;

/// A complete read's peers: how many, and how many have an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peers {
    pub count: usize,
    pub endpointed: usize,
}

impl Peers {
    pub fn of(peers: &[wireguard::Peer]) -> Peers {
        Peers {
            count: peers.len(),
            endpointed: peers.iter().filter(|p| p.endpoint.is_some()).count(),
        }
    }

    /// At least one peer, each with an endpoint (FR-KS-10's closing).
    pub fn all_endpointed(self) -> bool {
        self.count > 0 && self.endpointed == self.count
    }

    /// No peer has an endpoint, a device without peers included: it cannot
    /// send anything (FR-ROUTE-7's wait for an endpoint).
    pub fn cannot_send(self) -> bool {
        self.endpointed == 0
    }
}

/// How long an overlay waits for an endpoint before
/// `overlay_waiting_for_endpoint` (FR-ROUTE-7).
pub const ENDPOINT_GRACE: Duration = Duration::from_secs(30);

/// FR-API-6's state of an overlay in a family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FamilyState {
    pub coverage: &'static str,
    /// `present`, `never_present` (since the daemon started) or `withdrawn`.
    pub default_route: &'static str,
    /// [`Overlay::usable`] in the family (`polywan_overlay_usable`): it
    /// follows the coverage and the wait for an endpoint, which the state
    /// already holds.
    #[serde(skip)]
    pub usable: bool,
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
    /// No peer of its device has an endpoint (FR-ROUTE-7).
    pub waiting_for_endpoint: bool,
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
    /// the index it was read on (FR-ROUTE-7, FR-KS-10); a failed read
    /// removes it (unknown).
    peers: PeerReads,
    /// The devices of open bootstrap windows, read once a second, as are
    /// the overlays that wait for an endpoint.
    fast: BTreeSet<String>,
    /// The devices whose latest read was not complete: their entry in
    /// `peers` is the last complete read's, which no longer decides the
    /// wait for an endpoint.
    stale: BTreeSet<String>,
    /// Since when each overlay waits for an endpoint, on both clocks.
    endpoint_since: BTreeMap<String, (Instant, SystemTime)>,
    /// Devices whose peers only a read asked for from now on may decide
    /// (a bootstrap window newly possible): with the read in flight then,
    /// whose answer does not count.
    refresh: BTreeMap<String, Option<u64>>,
    /// Since when each overlay is derived, on the wall clock (its
    /// derivation epoch, PK9-D20).
    derived: BTreeMap<String, SystemTime>,
    published: BTreeMap<String, Published>,
    /// The `overlay_not_derived` and `overlay_waiting_for_endpoint`
    /// findings.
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

    /// With what the reads before the first pass showed of the declared
    /// devices' peers (FR-ROUTE-7).
    pub fn with_peers(mut self, peers: PeerReads) -> Tracker {
        self.peers = peers;
        self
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
        // flight or waits for its retry (PK9-R1); also a declared one whose
        // peers are not known (never read, or the last read failed: the
        // wait for an endpoint and the bootstrap window need them, PK9-F50,
        // PK9-F55).
        for (interface, i, peers) in present(&self.current, &self.undeclared) {
            let read = matches!(self.devices.get(interface), Some((at, Device::Read(_))) if *at == i);
            let unpeered = peers && !matches!(self.peers.get(interface), Some((at, _)) if *at == i);
            if !read || unpeered {
                let r = self.reads.entry(interface.to_owned()).or_default();
                if r.flight.is_none() && r.retry.is_none() {
                    r.wanted = true;
                }
            }
        }
        self.stale.retain(|i| self.peers.contains_key(i));
        self.refresh.retain(|i, _| configured.contains(i.as_str()));
        super::mark_waiting(&mut self.current, &self.peers, &self.stale);
        // A waiting overlay is read once a second; a device seeded at
        // startup, which no read of this run has seen, is read at once.
        for o in self.current.iter().filter(|o| o.waiting) {
            let r = self.reads.entry(o.interface.clone()).or_default();
            if r.last.is_none() && r.flight.is_none() && r.retry.is_none() {
                r.wanted = true;
            }
        }
    }

    /// The planner's overlays (FR-ROUTE-7).
    pub fn inputs(&self) -> Vec<OverlayInput> {
        self.current.iter().map(Overlay::input).collect()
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
            self.stale.remove(&name);
            self.refresh.remove(&name);
            self.endpoint_since.remove(&name);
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
    pub fn jobs(&mut self, now: Instant, mut seq: impl FnMut() -> u64) -> Vec<Job> {
        let mut out = Vec::new();
        let devices = present(&self.current, &self.undeclared)
            .map(|(n, i, peers)| (n.to_owned(), i, peers))
            .collect::<Vec<_>>();
        for (interface, ifindex, peers) in devices {
            let polled_fast = self.is_fast(&interface);
            let Some(r) = self.reads.get_mut(&interface) else {
                continue;
            };
            if r.flight.is_some() || r.unseen {
                continue;
            }
            // An owed read and a poll wait for a failure's retry (PK9-F35,
            // PK9-R8).
            let retry_due = r.retry.is_none_or(|(at, _)| now >= at);
            let fast = polled_fast && r.last.is_none_or(|l| now >= l + FAST);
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
}

/// The peers of `interface` are unknown until its next complete read: an
/// unknown state never waits for an endpoint, and a wait seen again
/// afterwards starts its 30 s anew (FR-ROUTE-7). The last complete read
/// stays for the bootstrap window, whose opening a failed read must not
/// cancel. Whether a pass is due. (A function of the fields: the read's
/// entry is borrowed meanwhile.)
fn peers_unknown(
    peers: &PeerReads,
    stale: &mut BTreeSet<String>,
    endpoint_since: &mut BTreeMap<String, (Instant, SystemTime)>,
    interface: &str,
) -> bool {
    endpoint_since.remove(interface);
    peers.contains_key(interface) && stale.insert(interface.to_owned())
}

impl Tracker {
    /// The bootstrap windows of `interfaces` are to be decided by a read
    /// of their peers asked for from now on: a window became possible (the
    /// kill switch or `bootstrap_dns` turned on), whose trigger the peers
    /// read before must not consume (FR-KS-10, Codex NM-I11). Meanwhile
    /// [`Tracker::peers`] answers nothing for them; the wait for an endpoint
    /// keeps what was read (NM-I17). WireGuard devices only (NM-I18).
    pub fn read_peers_again(&mut self, interfaces: &[String]) {
        for i in interfaces {
            if !self
                .current
                .iter()
                .any(|o| &o.interface == i && o.is_wireguard() && o.ifindex.is_some())
            {
                continue;
            }
            let r = self.reads.entry(i.clone()).or_default();
            r.wanted = true;
            self.refresh.insert(i.clone(), r.flight);
        }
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
                // The backoff ends only with the read asked for: a
                // settings-only answer to a peers job keeps doubling it.
                if d.peers.is_some() || !job.peers {
                    r.retry = None;
                }
                self.devices
                    .insert(interface.to_owned(), (ifindex, Device::Read(d.header)));
                // A read in flight when a window became possible decides
                // nothing for the window; the owed read does (NM-I11).
                match self.refresh.get(interface) {
                    Some(Some(seq)) if *seq == job.seq => {
                        self.refresh.insert(interface.to_owned(), None);
                    }
                    Some(_) if d.peers.is_some() => {
                        // The window's input known again: a pass is due.
                        self.refresh.remove(interface);
                        came_up = true;
                    }
                    _ => {}
                }
                if let Some(peers) = &d.peers {
                    let p = Peers::of(peers);
                    // A device that can send ends any wait, so that a later
                    // wait starts its 30 s anew even when no pass observed
                    // this read (FR-ROUTE-7).
                    if !p.cannot_send() {
                        self.endpoint_since.remove(interface);
                    }
                    let fresh = self.stale.remove(interface);
                    if self.peers.insert(interface.to_owned(), (ifindex, p)) != Some((ifindex, p)) || fresh {
                        came_up = true;
                    }
                } else if job.peers {
                    // The settings alone: the peers could not be read. They
                    // are unknown (FR-ROUTE-7) and read again after the
                    // retry's delay.
                    r.back_off(now);
                    came_up |= peers_unknown(&self.peers, &mut self.stale, &mut self.endpoint_since, interface);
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
                r.back_off(now);
                self.devices.insert(interface.to_owned(), (ifindex, Device::Unread));
                came_up |= peers_unknown(&self.peers, &mut self.stale, &mut self.endpoint_since, interface);
            }
            Err(e) => {
                came_up |= peers_unknown(&self.peers, &mut self.stale, &mut self.endpoint_since, interface);
                tracing::warn!(overlay = interface, "reading the WireGuard device: {e}");
                r.back_off(now);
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
    /// transports whose elements the applied table holds (`authorised`)
    /// and the overlays whose DNS bootstrap window expired, or whose
    /// opening the 10-minute limit refused, while they waited, with when
    /// the next may open (`expired`, FR-KS-10: under the
    /// kill switch their wait is a warning naming that time); returns the
    /// events of what changed, and whether the findings did.
    pub fn observe(
        &mut self,
        cfg: &Resolved,
        now: Instant,
        authorised: &BTreeSet<(u32, u32)>,
        expired: &BTreeMap<String, SystemTime>,
    ) -> (Vec<NewEvent>, bool) {
        let kill_switch = cfg.routing.overlay_kill_switch;
        let configured: BTreeSet<&str> = cfg.overlays.iter().map(|o| o.interface.as_str()).collect();
        let ids: BTreeSet<UplinkId> = cfg.overlays.iter().map(|o| o.id).collect();
        self.refused.retain(|i, _| configured.contains(i.as_str()));
        self.had_default.retain(|(id, _)| ids.contains(id));
        self.tunnels.retain(|i, _| configured.contains(i.as_str()));
        self.derived.retain(|i, _| configured.contains(i.as_str()));
        self.endpoint_since.retain(|i, _| configured.contains(i.as_str()));
        let mut events = Vec::new();
        // The findings' substances by overlay before this pass, built once.
        let before = by_overlay(&self.findings);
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
            let Some(ended) = before.get(i.as_str()) else {
                continue;
            };
            let mut e = NewEvent::new(
                EventBody::OverlayChanged {
                    old: old.and_then(|s| serde_json::to_value(s).ok()),
                    new: None,
                },
                format!("overlay {i}: no longer configured"),
            )
            .object(crate::doc::Object::new(ObjectKind::Overlay, &i));
            e.findings = crate::events::finding_changes(ended, &crate::events::Substances::new());
            events.push(e);
        }
        let wall = SystemTime::now();
        let mut findings = Vec::new();
        let final_guard = *Layout::of(cfg).priorities().end();
        let mut states = Vec::with_capacity(self.current.len());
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
            // FR-ROUTE-7: the wait for an endpoint, reported after 30 s; a
            // warning while new connections may leave outside the VPN, or
            // while the kill switch blocks the name's lookup for good.
            if o.waiting {
                let (s, at) = *self.endpoint_since.entry(i.clone()).or_insert((now, wall));
                if now.duration_since(s) >= ENDPOINT_GRACE {
                    let covers = o
                        .offers
                        .iter()
                        .any(|(f, offer)| cfg.manages(*f) && offer.coverage != Coverage::None);
                    let report = match (kill_switch, expired.get(i)) {
                        (true, Some(next)) => WaitReport::Expired(*next),
                        (true, None) => WaitReport::KillSwitch,
                        (false, _) if covers => WaitReport::Outside,
                        (false, _) => WaitReport::Specific,
                    };
                    let (summary, detail) = waiting_texts(i, report);
                    findings.extend(logged(Finding::new(
                        Code::OverlayWaitingForEndpoint,
                        match report {
                            WaitReport::Outside | WaitReport::Expired(_) => Severity::Warning,
                            WaitReport::KillSwitch | WaitReport::Specific => Severity::Info,
                        },
                        crate::doc::Object::new(ObjectKind::Overlay, i),
                        summary,
                        detail,
                        crate::events::rfc3339(at),
                    )));
                }
            } else {
                self.endpoint_since.remove(i);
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
            states.push(self.state_of(cfg, o, reported));
        }
        // FR-EV-1, FR-API-7: the finding's appearance, end and material
        // change (another table or interface in the remedy) are reported,
        // from the substances by overlay built once per pass.
        let after = by_overlay(&findings);
        let none = crate::events::Substances::new();
        for (o, state) in self.current.iter().zip(states) {
            let i = &o.interface;
            let changes = crate::events::finding_changes(
                before.get(i.as_str()).unwrap_or(&none),
                after.get(i.as_str()).unwrap_or(&none),
            );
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
            waiting_for_endpoint: o.waiting,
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
                            usable: o.usable(f),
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

    /// The waiting state of the overlay on `interface` (FR-API-6), the
    /// first that applies: with the kill switch on,
    /// `waiting_for_derivation` until its transport's element is applied
    /// (FR-KS-5); in either mode, `waiting_for_endpoint` while no peer of
    /// its device has an endpoint (FR-ROUTE-7); with the kill switch on,
    /// `waiting_for_tunnel` until a WireGuard tunnel first carries traffic.
    pub fn waiting(&self, cfg: &Resolved, interface: &str) -> Option<&'static str> {
        let kill_switch = cfg.routing.overlay_kill_switch;
        let tunnel = self.tunnels.get(interface);
        if kill_switch && tunnel.is_none_or(|t| t.authorised.is_none()) {
            Some("waiting_for_derivation")
        } else if self.waits_for_endpoint(interface) {
            Some("waiting_for_endpoint")
        } else if kill_switch && tunnel.is_some_and(Tunnel::waiting) {
            Some("waiting_for_tunnel")
        } else {
            None
        }
    }

    /// Whether the overlay on `interface` waits for an endpoint
    /// (FR-ROUTE-7), whatever the status shows first.
    pub fn waits_for_endpoint(&self, interface: &str) -> bool {
        self.current.iter().any(|o| o.waiting && o.interface == interface)
    }

    /// What the last complete read of the device on `interface`, still on
    /// index `ifindex`, showed of its peers.
    pub fn peers(&self, interface: &str, ifindex: u32) -> Option<Peers> {
        if self.refresh.contains_key(interface) {
            return None;
        }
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

    /// The devices of the open bootstrap windows, read once a second.
    pub fn poll_fast(&mut self, interfaces: BTreeSet<String>) {
        self.fast = interfaces;
    }

    /// Whether the device on `interface` is read once a second: its
    /// bootstrap window is open, or its overlay waits for an endpoint
    /// (FR-ROUTE-7, FR-KS-10).
    fn is_fast(&self, interface: &str) -> bool {
        self.fast.contains(interface) || self.waits_for_endpoint(interface)
    }

    /// When the once-a-second read of an overlay that waits for an
    /// endpoint is due: a deadline of the State's loop only, which
    /// dispatches the reads (a read that changes something asks for a pass
    /// itself), so that a long wait reads once a second without a pass
    /// every second (Fable NM-F7). One already due wakes the loop shortly
    /// (Codex NM-I22).
    pub fn next_read(&self) -> Option<Instant> {
        let now = Instant::now();
        self.reads
            .iter()
            .filter(|(i, r)| r.flight.is_none() && r.retry.is_none() && !self.fast.contains(*i))
            .filter(|(i, _)| self.waits_for_endpoint(i))
            .filter_map(|(_, r)| r.last.map(|l| l + FAST))
            .map(|at| at.max(now + Duration::from_millis(100)))
            .min()
    }

    /// When a read's retry or poll (a tunnel's, an open window's), a
    /// refusal's grace, a not-connecting observation or a wait's report is
    /// due: deadlines of a pass. The wait's report stays due until a pass
    /// has evaluated it (the State drops deadlines before its last pass,
    /// Codex NM-I21).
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
        // Only reports not published yet: a published one's past deadline
        // would hide another's (Codex NM-I24).
        let endpoints = self
            .endpoint_since
            .iter()
            .filter(|(i, _)| {
                !self
                    .findings
                    .iter()
                    .any(|f| f.code() == Code::OverlayWaitingForEndpoint && f.object().name.as_str() == i.as_str())
            })
            .map(|(_, (s, _))| *s + ENDPOINT_GRACE);
        reads.chain(graces).chain(connecting).chain(endpoints).min()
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

/// Which text of `overlay_waiting_for_endpoint` applies (FR-ROUTE-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitReport {
    /// A warning: the kill switch off, the overlay covering the default
    /// stage, so that new connections may leave outside the VPN.
    Outside,
    /// Information with the kill switch on.
    KillSwitch,
    /// A warning with the kill switch on, once the overlay's DNS bootstrap
    /// window has expired or the 10-minute limit refused one: the name's
    /// lookup stays blocked until another window opens, no earlier than the
    /// time it holds.
    Expired(SystemTime),
    /// Information with the kill switch off, the overlay covering nothing
    /// at the default stage.
    Specific,
}

/// `overlay_waiting_for_endpoint`'s summary and detail for `overlay`
/// (FR-ROUTE-7).
pub fn waiting_texts(overlay: &str, report: WaitReport) -> (String, String) {
    let o = overlay;
    let fine = "if the other side is the one that connects to this machine, nothing is wrong.";
    let why = format!("Why: {o} has no server address (Endpoint), so it cannot send anything");
    match report {
        WaitReport::Outside => (
            format!("{o} has no server address yet: new connections that would use it may leave outside the VPN"),
            format!(
                "If {o}'s server is given by name, check that this machine can resolve it; {fine} To block those connections instead, turn the kill switch on (routing.overlay_kill_switch = true). {why}; until it has one, PolyWAN sends the new connections that would use {o} as their default route through your other VPNs or through the lines, and those sent through the lines stay there until they close, also after {o} starts."
            ),
        ),
        WaitReport::KillSwitch => (
            format!("{o} has no server address yet and carries no traffic until it has one"),
            format!(
                "If {o}'s server is given by name, give it as an IP address in Endpoint, or set bootstrap_dns = true in {o}'s [[overlay]] block if it is not set yet; {fine} {why}: connections to the networks routed specifically through {o} fail until it has one, and with the kill switch on, new connections that would use {o} as their default route are blocked or use your other VPNs meanwhile."
            ),
        ),
        WaitReport::Expired(next) => (
            format!("{o} has no server address and its DNS bootstrap is closed"),
            format!(
                "Restart {o} at {} or later, when the DNS bootstrap may open again: take it down and up again, so that its interface appears again and its server's name is looked up again (for a NetworkManager profile: nmcli connection down, then nmcli connection up, followed by the profile's name; nmcli connection up alone keeps the interface), or give the server as an IP address in Endpoint; {fine} {why}: its DNS bootstrap, which lasts 2 minutes, is closed, and with the kill switch on, the router's DNS queries that would leave through the lines are blocked until it opens again, which happens only when {o} appears again, a line becomes ready or PolyWAN starts, at most once every 10 minutes; meanwhile new connections that would use {o} as their default route are blocked or use your other VPNs.",
                crate::events::rfc3339(next)
            ),
        ),
        WaitReport::Specific => (
            format!("{o} has no server address yet and carries no traffic until it has one"),
            format!(
                "If {o}'s server is given by name, check that this machine can resolve it; {fine} {why}, and connections to the networks routed through {o} fail until it has one."
            ),
        ),
    }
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

/// The WireGuard devices present, by name and index: the declared
/// overlays' (with their peers, `true`), then the undeclared ones' (the
/// first part of a dump only, `false`).
fn present<'a>(current: &'a [Overlay], undeclared: &'a [(String, u32)]) -> impl Iterator<Item = (&'a str, u32, bool)> {
    current
        .iter()
        .filter(|o| o.is_wireguard())
        .filter_map(|o| Some((o.interface.as_str(), o.ifindex?, true)))
        .chain(undeclared.iter().map(|(n, i)| (n.as_str(), *i, false)))
}

/// The findings' [`crate::events::Substances`] by overlay: by their
/// object's name, the overlay's interface.
fn by_overlay(findings: &[Finding]) -> BTreeMap<&str, crate::events::Substances> {
    let mut groups: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        groups.entry(f.object().name.as_str()).or_default().push(f);
    }
    groups
        .into_iter()
        .map(|(i, fs)| (i, crate::events::substances(fs)))
        .collect()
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
    if s.waiting_for_endpoint {
        m += ", waiting for an endpoint";
    }
    for (f, st) in &s.families {
        m += &format!("; {f} {} (default route {})", st.coverage, st.default_route);
    }
    m
}

#[cfg(test)]
mod tests;
