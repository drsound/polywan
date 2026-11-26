//! The kill switch's record of rejected packets (SPEC.md FR-KS-9, FR-KS-12;
//! design note 9 D10, D11 as amended in rounds 1 and 2: PK9-D8, PK9-D18,
//! PK9-D19, PK9-F4 to PK9-F6). The ruleset's record sets count, per
//! rejecting stage, family, interface, destination, protocol, port and the
//! mark's bits outside the field, the packets the forward and output stages
//! reject (`nft::SetKind::Record`); the State reads them with the counters
//! every 10 s and keeps what it read across table replacements, which empty
//! the kernel's sets, for 10 minutes after each destination's last packet.
//! Each destination is attributed to one report: FR-KS-12's three findings
//! for the rejecting uplink's on-link destinations, FR-KS-6's family,
//! a declared overlay's own transport, FR-ROUTE-10's program marking its
//! sockets, or FR-KS-9's undeclared-VPN text, reported once per
//! destination while it stays recorded. Counts are rejected packets: a
//! program's retries count each time (amendment 7755f46).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use serde_json::Value;

use crate::doc::finding::logged;
use crate::doc::{Code, Finding, Object, ObjectKind, Severity};
use crate::events::{EventBody, NewEvent, rfc3339};
use crate::localnet::Local;
use crate::model::{Family, UplinkId};
use crate::status::{BlockedStatus, KillSwitchStatus};

/// How long a destination stays in the record after its last packet,
/// whatever the kernel's sets hold (FR-KS-12's findings clear after it).
pub const KEEP: Duration = Duration::from_secs(600);

/// At most this many destinations are kept, the most recent ones: what
/// the kernel's sets can hold at once.
pub const KEPT: usize = 8 * crate::nft::RECORD_SIZE as usize;

/// At most this many destinations are reported one by one (an event and a
/// log line) in any 10 minutes; the others are counted in one log line
/// and listed in the status (FR-KS-9: "rate-limited").
pub const REPORTS: usize = 16;

/// The rejecting stages, which record what they reject: forward and
/// output.
pub use crate::nft::Stage;

/// A recorded destination: one element of a record set.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub stage: Stage,
    pub family: Family,
    /// The interface the rejected packets were to leave through.
    pub interface: String,
    pub address: IpAddr,
    /// The protocol as nftables names it (`tcp`, `udp`, `icmp`,
    /// `ipv6-icmp`), or its number.
    pub protocol: String,
    /// The destination port, for TCP and UDP.
    pub port: Option<u16>,
    /// The packets' mark bits outside the PolyWAN field.
    pub mark: u32,
}

impl Key {
    /// The destination as FR-KS-9 writes it: `ADDRESS:PORT/PROTOCOL`
    /// (`[ADDRESS]:PORT` for IPv6), `ADDRESS/PROTOCOL` without a port.
    pub fn destination(&self) -> String {
        match (self.port, self.address) {
            (Some(p), IpAddr::V6(a)) => format!("[{a}]:{p}/{}", self.protocol),
            (Some(p), a) => format!("{a}:{p}/{}", self.protocol),
            (None, a) => format!("{a}/{}", self.protocol),
        }
    }

    /// The destination's identity for the once-only report: the same
    /// address, port and protocol through any uplink or stage.
    fn identity(&self) -> (IpAddr, Option<u16>, String) {
        (self.address, self.port, self.protocol.clone())
    }

    fn dns(&self) -> bool {
        matches!(self.protocol.as_str(), "tcp" | "udp") && matches!(self.port, Some(53 | 853))
    }
}

/// One element as listed: its key, its packets, and the time since its
/// last packet (the timeout less what remains, to the second).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub key: Key,
    pub packets: u64,
    pub idle: Duration,
}

/// The printable protocol name of a listed key part, bounded.
fn protocol(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_graphic()) => {
            Some(s.clone())
        }
        Value::Number(n) => n.as_u64().filter(|n| *n <= 255).map(|n| n.to_string()),
        _ => None,
    }
}

/// One listed element of a record set; `None` when it does not read as
/// one (an element written by another program is left out).
fn sample(stage: Stage, family: Family, port: bool, e: &Value) -> Option<Sample> {
    let e = e.get("elem")?;
    let parts = e.get("val")?.get("concat")?.as_array()?;
    let (interface, address, proto, dport, mark) = match (port, parts.as_slice()) {
        (true, [i, a, p, d, m]) => (i, a, p, Some(d), m),
        (false, [i, a, p, m]) => (i, a, p, None, m),
        _ => return None,
    };
    let interface = interface.as_str().filter(|i| !i.is_empty() && i.len() <= 15)?;
    let address: IpAddr = address.as_str()?.parse().ok()?;
    if Family::of(address) != family {
        return None;
    }
    let port = match dport {
        Some(d) => Some(u16::try_from(d.as_u64()?).ok()?),
        None => None,
    };
    let expires = e.get("expires").and_then(Value::as_u64).unwrap_or(0);
    Some(Sample {
        key: Key {
            stage,
            family,
            interface: interface.to_owned(),
            address,
            protocol: protocol(proto)?,
            port,
            mark: u32::try_from(mark.as_u64()?).ok()?,
        },
        packets: e.get("counter")?.get("packets")?.as_u64()?,
        idle: Duration::from_secs(crate::nft::RECORD_TIMEOUT_S.saturating_sub(expires)),
    })
}

/// The record sets' elements in a listing of PolyWAN's table, with the
/// table's handle first, then the sets': a replaced table has a new
/// handle (the kernel numbers tables per network namespace), while its
/// sets, numbered per table, get the same handles again; a set replaced
/// alone gets a new one.
pub fn samples(listing: &Value) -> (Vec<u64>, Vec<Sample>) {
    let mut handles: Vec<u64> = crate::nftctl::objects(listing)
        .filter_map(|o| o.get("table")?.get("handle")?.as_u64())
        .take(1)
        .collect();
    let mut sets = Vec::new();
    let mut out = Vec::new();
    for s in crate::nftctl::objects(listing).filter_map(|o| o.get("set")) {
        let Some((stage, family, port)) = s
            .get("name")
            .and_then(Value::as_str)
            .and_then(crate::nft::parse_record_set)
        else {
            continue;
        };
        sets.extend(s.get("handle").and_then(Value::as_u64));
        out.extend(
            s.get("elem")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|e| sample(stage, family, port, e)),
        );
    }
    sets.sort_unstable();
    handles.extend(sets);
    (handles, out)
}

/// What the record keeps of a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// When a reading first showed it.
    pub first: SystemTime,
    /// When its last packet was rejected, to the second.
    pub last: SystemTime,
    /// The packets of earlier kernel elements: a replaced table's, an
    /// element that expired and came back.
    earlier: u64,
    /// The packets of the kernel's current element.
    live: u64,
    /// In the last reading.
    present: bool,
}

impl Entry {
    /// The rejected packets since it was first read.
    pub fn packets(&self) -> u64 {
        self.earlier + self.live
    }

    /// When it was first rejected, as far as the readings show: a first
    /// reading can find a packet older than itself.
    pub fn since(&self) -> SystemTime {
        self.first.min(self.last)
    }
}

/// The State's record.
#[derive(Debug, Default)]
pub struct Record {
    entries: BTreeMap<Key, Entry>,
    /// The record sets' handles of the last reading.
    handles: Vec<u64>,
    /// The destinations reported with FR-KS-9's text, with when they were
    /// last seen: kept for 10 minutes after that, also when the cut to
    /// `KEPT` drops them, so that the cut cannot make one new again.
    reported: BTreeMap<(IpAddr, Option<u16>, String), SystemTime>,
}

impl Record {
    /// A reading at `now`: the sets' `handles` and their elements.
    pub fn read(&mut self, now: SystemTime, handles: Vec<u64>, samples: Vec<Sample>) {
        // A replaced table's sets start empty: what was counted stays.
        let replaced = handles != self.handles;
        self.handles = handles;
        for e in self.entries.values_mut() {
            if replaced {
                e.earlier += e.live;
                e.live = 0;
            }
            e.present = false;
        }
        for s in samples {
            let last = now.checked_sub(s.idle).unwrap_or(now);
            let e = self.entries.entry(s.key).or_insert(Entry {
                first: now,
                last,
                earlier: 0,
                live: 0,
                present: false,
            });
            // A count below the last one is a new element (it expired and
            // came back between two readings).
            if s.packets < e.live {
                e.earlier += e.live;
            }
            e.live = s.packets;
            e.last = e.last.max(last);
            e.present = true;
        }
        // An element gone from the kernel's set is no longer counted there.
        for e in self.entries.values_mut().filter(|e| !e.present) {
            e.earlier += e.live;
            e.live = 0;
        }
        self.entries
            .retain(|_, e| e.present || now.duration_since(e.last).unwrap_or_default() <= KEEP);
        keep_newest(&mut self.entries, KEPT, |e| e.last);
        for (k, e) in &self.entries {
            if let Some(t) = self.reported.get_mut(&k.identity()) {
                *t = (*t).max(e.last);
            }
        }
        self.reported
            .retain(|_, t| now.duration_since(*t).unwrap_or_default() <= KEEP);
        // Bounded like the entries: the oldest go first.
        keep_newest(&mut self.reported, 2 * KEPT, |t| *t);
    }

    /// The packets of the kernel's current elements of `stage`: the stage's
    /// counters less this are the rejections the record does not hold
    /// (PK9-D19).
    pub fn live(&self, stage: Stage) -> u64 {
        self.entries
            .iter()
            .filter(|(k, e)| k.stage == stage && e.present)
            .map(|(_, e)| e.live)
            .sum()
    }

    pub fn entries(&self) -> impl Iterator<Item = (&Key, &Entry)> {
        self.entries.iter()
    }

    /// Marks `key`'s destination reported; whether it was not yet.
    /// Whether `key`'s destination was reported already.
    pub fn reported(&self, key: &Key) -> bool {
        self.reported.contains_key(&key.identity())
    }

    pub fn report(&mut self, key: &Key) -> bool {
        let last = self.entries.get(key).map_or(SystemTime::UNIX_EPOCH, |e| e.last);
        match self.reported.entry(key.identity()) {
            std::collections::btree_map::Entry::Occupied(mut o) => {
                *o.get_mut() = (*o.get()).max(last);
                false
            }
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(last);
                true
            }
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Keeps the newest `n` values of `map` by `time`, and those as new as
/// the `n`-th newest: the oldest go first.
fn keep_newest<K: Ord, V>(map: &mut BTreeMap<K, V>, n: usize, time: impl Fn(&V) -> SystemTime) {
    if map.len() > n {
        let mut times: Vec<SystemTime> = map.values().map(&time).collect();
        times.sort_unstable();
        let cut = times[map.len() - n];
        map.retain(|_, v| time(v) >= cut);
    }
}

/// Why a destination of an uplink's network is not covered by the
/// local-network exception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotCovered {
    Public,
    Overlay(String),
    /// Inside the routes an absent overlay had (FR-KS-12's remembered cut).
    OverlayDown(String),
    /// Inside an on-link prefix shorter than any local network's (`/16`,
    /// `/48`): a network announcing internet addresses as local
    /// (CVE-2024-3661's technique).
    Announced(IpNet),
}

/// The on-link prefix of `local` holding `a` that announces internet
/// addresses as local: the most specific one, when shorter than `/16`
/// (IPv4) or `/48` (IPv6).
fn announced(local: &Local, a: IpAddr) -> Option<IpNet> {
    let p = local
        .onlink
        .iter()
        .filter(|n| n.contains(&a))
        .max_by_key(|n| n.prefix_len())?;
    let shortest_lan = if a.is_ipv4() { 16 } else { 48 };
    (p.prefix_len() < shortest_lan).then_some(*p)
}

/// The report a recorded destination is attributed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attribution {
    /// `local_network_blocked`: the key is off and the exception would
    /// let it out (FR-KS-12).
    LocalBlocked,
    /// `local_network_dns_blocked`: a DNS port on the local networks.
    LocalDns,
    /// `local_network_not_covered`: on the uplink's network, never local.
    LocalNotCovered(NotCovered),
    /// Multicast or broadcast, or on the uplink's network and let out by
    /// the key: no report (FR-KS-12's findings are raised by unicast only).
    Local,
    /// A family the uplink does not enable (FR-KS-6).
    UnmanagedFamily,
    /// A declared overlay's own transport, rejected before it was derived.
    Overlay(String),
    /// A program marking its sockets outside the field (FR-ROUTE-10).
    ForeignMark(String),
    /// FR-KS-9's undeclared-VPN report.
    Undeclared,
    /// FR-KS-9's report of DNS (TCP or UDP 53 and 853) blocked while no
    /// overlay carries it.
    Dns,
    /// Through a device in an identity conflict with a declared uplink
    /// (FR-KS-1): `identity_conflict` reports the conflict, no event.
    IdentityConflict,
}

impl Attribution {
    /// The report's name in the status.
    pub fn as_str(&self) -> &'static str {
        match self {
            Attribution::LocalBlocked => "local_network_blocked",
            Attribution::LocalDns => "local_network_dns_blocked",
            Attribution::LocalNotCovered(_) => "local_network_not_covered",
            Attribution::Local => "local_network",
            Attribution::UnmanagedFamily => "kill_switch_unmanaged_family",
            Attribution::Overlay(_) => "overlay_transport",
            Attribution::ForeignMark(_) => "foreign_mark_socket",
            Attribution::Undeclared => "undeclared_vpn",
            Attribution::Dns => "dns_blocked",
            Attribution::IdentityConflict => "identity_conflict",
        }
    }
}

/// A configured uplink as the classification needs it.
#[derive(Clone, Debug)]
pub struct Uplink {
    pub id: UplinkId,
    pub name: String,
    pub interface: String,
    pub families: BTreeSet<Family>,
}

/// A marked router socket: its protocol, destination, mark's bits outside
/// the field and holders' names.
#[derive(Clone, Debug)]
pub struct Marked {
    pub protocol: &'static str,
    pub remote: std::net::SocketAddr,
    pub mark: u32,
    pub program: String,
}

/// What the classification reads besides the record.
#[derive(Clone, Debug, Default)]
pub struct Context {
    pub uplinks: Vec<Uplink>,
    pub local: BTreeMap<(UplinkId, Family), Local>,
    /// `overlay_kill_switch_allow_local_network`.
    pub allow_local: bool,
    /// The declared overlays' transports, `(interface, value, mask)` with
    /// the mask outside the field: derived, or known from the device.
    pub transports: Vec<(String, u32, u32)>,
    pub sockets: Vec<Marked>,
    /// A Tailscale overlay's control server, `(interface, address, TCP
    /// ports)`, when tailscaled's preferences give it as an address:
    /// tailscaled's TCP connections to it on the ports it dials, marked or
    /// not, are its own (FR-KS-9's evidence; `tailscale::State::control_address`).
    pub control: Option<(String, IpAddr, [u16; 3])>,
    /// The declared overlays whose interface is absent (the VPN down).
    pub absent: BTreeSet<String>,
    /// The devices in an identity conflict that the kill switch guards,
    /// with the name of the first uplink claiming each (FR-KS-1).
    pub conflicted: BTreeMap<String, String>,
    /// The kernel cannot list UDP sockets (no `udp_diag`, Raspberry Pi
    /// OS): the program behind a marked UDP rejection cannot be named.
    pub udp_unreadable: bool,
}

impl Context {
    /// The configured uplink on `interface`.
    pub fn uplink(&self, interface: &str) -> Option<&Uplink> {
        self.uplinks.iter().find(|u| u.interface == interface)
    }

    /// The uplink's name on `interface`, that of the first uplink claiming
    /// a device in an identity conflict, the interface's own without one.
    pub fn uplink_name(&self, interface: &str) -> String {
        self.uplink(interface).map_or_else(
            || {
                self.conflicted
                    .get(interface)
                    .cloned()
                    .unwrap_or_else(|| interface.to_owned())
            },
            |u| u.name.clone(),
        )
    }
}

/// Whether `a` is unicast: not multicast, not a broadcast of `local`.
fn unicast(a: IpAddr, local: Option<&Local>) -> bool {
    match a {
        IpAddr::V4(v) => !v.is_multicast() && !v.is_broadcast() && !local.is_some_and(|l| l.broadcasts.contains(&a)),
        IpAddr::V6(v) => !v.is_multicast(),
    }
}

/// The report of a recorded destination.
pub fn classify(key: &Key, cx: &Context) -> Attribution {
    if cx.conflicted.contains_key(&key.interface) {
        return Attribution::IdentityConflict;
    }
    let Some(u) = cx.uplink(&key.interface) else {
        return unexplained(key);
    };
    let local = cx.local.get(&(u.id, key.family));
    // Discovery and broadcasts are the link's, never a VPN's transport.
    if !unicast(key.address, local) {
        return Attribution::Local;
    }
    if let Some(l) = local.filter(|l| l.onlink(key.address) || l.allows(key.address)) {
        if !l.allows(key.address) {
            return Attribution::LocalNotCovered(match l.overlay_of(key.address) {
                Some(o) if cx.absent.contains(o) => NotCovered::OverlayDown(o.to_owned()),
                Some(o) => NotCovered::Overlay(o.to_owned()),
                None => announced(l, key.address).map_or(NotCovered::Public, NotCovered::Announced),
            });
        }
        if key.dns() {
            return Attribution::LocalDns;
        }
        return if cx.allow_local {
            Attribution::Local
        } else {
            Attribution::LocalBlocked
        };
    }
    if !u.families.contains(&key.family) {
        return Attribution::UnmanagedFamily;
    }
    // tailscaled runs on the router: a downlink host's connection to the
    // same address is not its own.
    if let Some((i, ..)) = cx.control.as_ref().filter(|(_, a, ports)| {
        *a == key.address
            && key.stage == Stage::Output
            && key.protocol == "tcp"
            && key.port.is_some_and(|p| ports.contains(&p))
    }) {
        return Attribution::Overlay(i.clone());
    }
    if key.mark != 0 {
        if let Some((i, ..)) = cx.transports.iter().find(|(_, value, mask)| key.mark & mask == *value) {
            return Attribution::Overlay(i.clone());
        }
        // Only a socket whose own tuple and mark match names a program
        // (PK9-D18), and only for the router's own packets.
        let program = cx.sockets.iter().find(|s| {
            key.stage == Stage::Output
                && s.mark == key.mark
                && s.protocol == key.protocol
                && s.remote.ip() == key.address
                && Some(s.remote.port()) == key.port
        });
        if let Some(s) = program {
            return Attribution::ForeignMark(s.program.clone());
        }
    }
    unexplained(key)
}

/// A destination no evidence explains: DNS has its own text (a router or
/// its downlinks resolving names while the VPN is not up yet).
fn unexplained(key: &Key) -> Attribution {
    if key.dns() {
        Attribution::Dns
    } else {
        Attribution::Undeclared
    }
}

/// What an undeclared or DNS report adds when its packets came from a
/// router socket with a mark (only then could a socket name the program)
/// over UDP on a kernel that cannot list UDP sockets: why no program is
/// named.
pub fn unnamed_note(key: &Key, cx: &Context) -> &'static str {
    if cx.udp_unreadable && key.stage == Stage::Output && key.mark != 0 && key.protocol == "udp" {
        " PolyWAN cannot name the program that sent them: this kernel cannot list UDP sockets (it has no udp_diag module), so a program that marks its own UDP sockets is reported this way."
    } else {
        ""
    }
}

/// FR-KS-9's report of a destination an undeclared VPN may have tried.
pub fn undeclared_text(key: &Key) -> String {
    format!(
        "The kill switch blocked connections to {}. Undeclared VPNs cannot establish their transport under this configuration. If this is your VPN, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic.",
        key.destination()
    )
}

/// FR-KS-9's report of blocked DNS: the router's own (output stage) or
/// the downlinks' (forward stage).
pub fn dns_text(key: &Key) -> String {
    let whose = match key.stage {
        Stage::Forward => "DNS queries from the downlinks",
        _ => "the router's DNS queries",
    };
    format!(
        "The kill switch blocked {whose} to {}: names cannot be resolved through the lines until the VPN is up. If this is your VPN's server, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic.",
        key.destination()
    )
}

/// The protocol and port as FR-KS-12's texts write them: `TCP port 631`,
/// `ICMP`.
fn port_text(key: &Key) -> String {
    let p = match key.protocol.as_str() {
        "ipv6-icmp" => "ICMPv6".to_owned(),
        p => p.to_uppercase(),
    };
    match key.port {
        Some(n) => format!("{p} port {n}"),
        None => p,
    }
}

/// The local network holding `a` among `local`'s allowed ones.
fn network_of(local: &Local, a: IpAddr) -> Option<IpNet> {
    local.allowed.iter().find(|n| n.contains(&a)).copied()
}

/// FR-KS-12's finding texts for `key`, attributed `a`, on uplink `u`:
/// the summary and the detail. `wireguard` names a declared WireGuard
/// overlay for the DNS remedy.
pub fn local_texts(
    a: &Attribution,
    key: &Key,
    u: &Uplink,
    local: &Local,
    wireguard: Option<&str>,
) -> Option<(String, String)> {
    let (name, addr) = (&u.name, key.address);
    Some(match a {
        Attribution::LocalBlocked => {
            let net = network_of(local, addr).map_or_else(|| addr.to_string(), |n| n.to_string());
            (
                format!("{name}: local network blocked by the kill switch"),
                format!(
                    "To reach devices on {name}'s local network ({net}) while the kill switch is on, set overlay_kill_switch_allow_local_network = true in [routing]. It then allows private local destinations on every network {name} joins, public ones included; a proxy on the local network can still carry internet traffic outside the VPN. Why: the kill switch lets nothing leave a line outside the VPN, local devices included (blocked: {addr}, {}).",
                    port_text(key)
                ),
            )
        }
        Attribution::LocalNotCovered(NotCovered::Public) => {
            let (remedy, what) = match addr {
                IpAddr::V6(_) => (
                    format!(
                        "use the device's IPv4 address, or add a local policy that sends that destination through {name}"
                    ),
                    "a global IPv6 address",
                ),
                IpAddr::V4(_) => (
                    format!("add a local policy that sends that destination through {name}"),
                    "a public IPv4 address",
                ),
            };
            (
                format!("{name}: {addr} is not covered by the local-network exception"),
                format!(
                    "To reach {addr} on {name}'s network, {remedy}. Why: allowing the local network covers only private addresses, so that no internet destination can leave outside the VPN, and {addr} is {what}."
                ),
            )
        }
        Attribution::LocalNotCovered(NotCovered::Announced(p)) => (
            format!("{name} announces internet addresses as local ({p})"),
            format!(
                "{name} announces internet addresses as local ({p}): PolyWAN keeps them in the VPN. This is how a known attack (CVE-2024-3661) tries to take traffic out of a VPN; nothing to do, but treat this network as untrusted."
            ),
        ),
        Attribution::LocalNotCovered(NotCovered::OverlayDown(o)) => (
            format!("{name}: {addr} is inside {o}'s routes"),
            format!(
                "{addr} is inside {o}'s routes, which PolyWAN keeps out of the local network while {o} is down, so that a network announcing them cannot take that traffic. To reach it directly through {name}, add a local policy for it; that traffic then bypasses the VPN."
            ),
        ),
        Attribution::LocalNotCovered(NotCovered::Overlay(o)) => (
            format!("{name}: {addr} is inside {o}'s routes"),
            format!(
                "{addr} is inside {o}'s routes: the VPN carries it. To reach it directly through {name} instead, add a local policy for it; that traffic then bypasses the VPN."
            ),
        ),
        Attribution::LocalDns => {
            let host = match addr {
                IpAddr::V4(_) => format!("{addr}/32"),
                IpAddr::V6(_) => format!("{addr}/128"),
            };
            let wg = wireguard.map_or_else(String::new, |w| format!(" (for wg-quick, DNS = in {w}.conf)"));
            (
                format!("{name}: DNS to the local network blocked by the kill switch"),
                format!(
                    "To resolve names while the kill switch is on, use the VPN's DNS server{wg}; if {addr} is a resolver you trust, add a local policy: scope = \"local\", user = \"systemd-resolve\" (systemd-resolved's user; another resolver's own unit or user), destination = \"{host}\", uplink = \"{name}\", fallback = \"block\"; note that every name the system looks up then reaches {addr}. Why: connections to DNS port {} of {addr} on {name}'s local network were blocked; allowing the local network does not allow this port.",
                    key.port.unwrap_or(53)
                ),
            )
        }
        _ => return None,
    })
}

/// The State's side of the record: what it read, the reports of the last
/// classification, the named counters, and FR-KS-12's findings.
#[derive(Debug, Default)]
pub struct Tracker {
    record: Record,
    reports: BTreeMap<Key, Attribution>,
    /// When the last reading was made, and when the destinations reported
    /// one by one in the last 10 minutes were (at most `REPORTS`).
    read_at: Option<SystemTime>,
    reported_at: std::collections::VecDeque<SystemTime>,
    /// The named counters' packets of the last reading.
    counters: BTreeMap<String, u64>,
    /// The destinations last counted as not reported one by one (logged
    /// when the count changes).
    unlisted: usize,
}

impl Tracker {
    /// A reading of the table at `now`: the record sets of `listing` and
    /// the named counters' `packets`.
    pub fn read(&mut self, now: SystemTime, listing: &Value, packets: BTreeMap<String, u64>) {
        let (handles, samples) = samples(listing);
        self.record.read(now, handles, samples);
        self.read_at = Some(now);
        self.counters = packets;
    }

    /// Whether the output stage rejected the router's DNS (TCP or UDP 53
    /// and 853) in the record's time (FR-KS-9's endpoint hint).
    pub fn dns_rejected(&self) -> bool {
        self.record.entries().any(|(k, _)| k.stage == Stage::Output && k.dns())
    }

    /// The rejections attributed to the declared overlay `interface`'s own
    /// transport: its packets, the interfaces they were to leave through,
    /// and whether one certainly happened before `epoch` (read before it,
    /// or its last packet a second before it, PK9-D20).
    pub fn overlay_rejections(&self, interface: &str, epoch: Option<SystemTime>) -> (u64, BTreeSet<String>, bool) {
        let mut out = (0, BTreeSet::new(), false);
        for (k, a) in &self.reports {
            if !matches!(a, Attribution::Overlay(i) if i == interface) {
                continue;
            }
            let Some(e) = self.record.entries.get(k) else { continue };
            out.0 += e.packets();
            out.1.insert(k.interface.clone());
            out.2 |= epoch.is_some_and(|t| e.first < t || e.last + Duration::from_secs(1) < t);
        }
        out
    }

    /// Forgets everything (the kill switch turned off).
    pub fn clear(&mut self) {
        *self = Tracker::default();
    }

    /// The packets of the named counter `name` at the last reading.
    pub fn counter(&self, name: &str) -> Option<u64> {
        self.counters.get(name).copied()
    }

    /// Classifies every recorded destination with `cx`: FR-KS-9's events
    /// for the destinations reported for the first time, and FR-KS-12's
    /// findings, one per code and uplink, naming its most recent
    /// destination. `wireguard` names a declared WireGuard overlay for the
    /// DNS remedy.
    pub fn refresh(&mut self, cx: &Context, wireguard: Option<&str>, since: &str) -> (Vec<NewEvent>, Vec<Finding>) {
        self.reports = self
            .record
            .entries()
            .map(|(k, _)| (k.clone(), classify(k, cx)))
            .collect();
        let mut events = Vec::new();
        let now = self.read_at.unwrap_or_else(SystemTime::now);
        while self
            .reported_at
            .front()
            .is_some_and(|t| now.duration_since(*t).unwrap_or_default() > KEEP)
        {
            self.reported_at.pop_front();
        }
        let mut unlisted = 0;
        let mut latest: BTreeMap<(Code, UplinkId), (&Key, &Uplink, SystemTime)> = BTreeMap::new();
        for (k, a) in &self.reports {
            let code = match a {
                Attribution::Undeclared | Attribution::Dns => {
                    // Marked reported only with its event: a destination
                    // first seen while the budget is spent gets its event
                    // once the budget allows, while it stays recorded
                    // (Mythos L7).
                    if !self.record.reported(k) && self.reported_at.len() >= REPORTS {
                        unlisted += 1;
                        continue;
                    }
                    if self.record.report(k) {
                        // What classified it (gate at dbcd8e1: a report for
                        // tailscaled's control port while its address was
                        // perhaps not known yet).
                        tracing::debug!(
                            destination = %k.destination(),
                            stage = ?k.stage,
                            mark = format_args!("{:#x}", k.mark),
                            control = ?cx.control,
                            transports = ?cx.transports,
                            "kill switch: a rejected destination reported as {a:?}"
                        );
                        self.reported_at.push_back(now);
                        let mut text = if *a == Attribution::Dns {
                            dns_text(k)
                        } else {
                            undeclared_text(k)
                        };
                        text.push_str(unnamed_note(k, cx));
                        events.push(
                            NewEvent::new(
                                EventBody::KillSwitchBlocked {
                                    address: Some(k.address.to_string()),
                                    port: k.port,
                                    protocol: Some(k.protocol.clone()),
                                    uplink: Some(cx.uplink_name(&k.interface)),
                                    program: None,
                                },
                                text,
                            )
                            .object(Object::new(ObjectKind::Destination, &k.destination())),
                        );
                    }
                    continue;
                }
                Attribution::LocalBlocked => Code::LocalNetworkBlocked,
                Attribution::LocalDns => Code::LocalNetworkDnsBlocked,
                Attribution::LocalNotCovered(_) => Code::LocalNetworkNotCovered,
                _ => continue,
            };
            let (Some(u), Some(e)) = (cx.uplink(&k.interface), self.record.entries.get(k)) else {
                continue;
            };
            let slot = latest.entry((code, u.id)).or_insert((k, u, e.last));
            if e.last > slot.2 {
                *slot = (k, u, e.last);
            }
        }
        let before = std::mem::replace(&mut self.unlisted, unlisted);
        if unlisted > 0 && unlisted != before {
            tracing::info!(
                "kill_switch_blocked: {unlisted} more destinations blocked, not reported one by one yet (at most {REPORTS} every 10 minutes); polywan status --details lists them"
            );
        }
        let mut findings = Vec::new();
        for ((code, id), (k, u, _)) in latest {
            let Some(local) = cx.local.get(&(id, k.family)) else {
                continue;
            };
            let Some((summary, detail)) = local_texts(&self.reports[k], k, u, local, wireguard) else {
                continue;
            };
            findings.extend(logged(Finding::new(
                code,
                Severity::Info,
                Object::new(ObjectKind::Uplink, &u.name),
                summary,
                detail,
                since.to_owned(),
            )));
        }
        (events, findings)
    }

    /// FR-API-6's `kill_switch` section while it is on, but for the local
    /// networks, the windows and tailscaled (their modules').
    pub fn status(&self, cx: &Context) -> KillSwitchStatus {
        let mut stages: BTreeMap<&'static str, u64> = [Stage::Forward, Stage::Output, Stage::Post]
            .into_iter()
            .map(|s| (s.title(), 0))
            .collect();
        for (name, n) in &self.counters {
            let stage = crate::nft::parse_kill_switch_counter(name)
                .map(|(s, ..)| s)
                .or_else(|| crate::nft::parse_conflict_counter(name).map(|(s, _)| s));
            if let Some(stage) = stage {
                *stages.entry(stage.title()).or_default() += n;
            }
        }
        let not_recorded = crate::nft::REJECTING
            .into_iter()
            .map(|s| (s.title(), stages[s.title()].saturating_sub(self.record.live(s))))
            .collect();
        let mut blocked: Vec<(&Key, &Entry)> = self.record.entries().collect();
        blocked.sort_by(|a, b| b.1.last.cmp(&a.1.last).then_with(|| a.0.cmp(b.0)));
        let blocked = blocked
            .into_iter()
            .map(|(k, e)| {
                let report = self.reports.get(k);
                BlockedStatus {
                    address: k.address,
                    port: k.port,
                    protocol: k.protocol.clone(),
                    uplink: cx.uplink_name(&k.interface),
                    family: k.family.key(),
                    stage: k.stage.title(),
                    packets: e.packets(),
                    first: rfc3339(e.since()),
                    last: rfc3339(e.last),
                    report: report.map_or(Attribution::Undeclared.as_str(), Attribution::as_str),
                    by: match report {
                        Some(Attribution::ForeignMark(p) | Attribution::Overlay(p)) => Some(p.clone()),
                        _ => None,
                    },
                }
            })
            .collect();
        KillSwitchStatus {
            state: "on",
            stages,
            blocked,
            not_recorded,
            local_networks: Vec::new(),
            bootstrap: Vec::new(),
            portal_login: None,
            tailscale: None,
        }
    }
}

#[cfg(test)]
mod tests;
