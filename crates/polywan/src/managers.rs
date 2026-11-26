//! The managers' reader (design note `core-gate-nm-reader.md`, settled at
//! the core gate; design note 9 D14): a read-only connection to the system
//! message bus, when one exists, reads NetworkManager's connectivity check
//! settings (FR-KS-13). It runs in its own task on the I/O runtime and
//! feeds the State's inbox; it never delays readiness or a pass.
//! NetworkManager is read at the start, when its name changes owner, on
//! every reconnection, when the State asks (full reconciliations), and
//! shortly after a `PropertiesChanged` signal of its main interface; no
//! method that changes state is ever called. A missing bus, an absent
//! NetworkManager, a failed call or an expired deadline make the view
//! unknown, which raises nothing.
//!
//! Package 12 (design note 12 D11, PK12-D12, D13, D18) adds each
//! NetworkManager device's connectivity (FR-PORTAL-3, FR-PROBE-6) and DNS
//! servers, systemd-resolved's per-link servers (`DNSEx`, `DNS` before
//! v247), and the per-interface records of the file sources: Debian's
//! resolvconf, openresolv, dhcpcd without resolvconf, and pppd's
//! `usepeerdns` file (FR-COEX-5). The files are read with the trusted
//! reads, at every read the State asks for (full reconciliations, reloads)
//! and with each bus read, also without a bus. Every source fails on its
//! own: one unreadable leaves the others. The State attributes what is read
//! to uplinks ([`attribute`]); the reader knows no configuration.
//!
//! The active connections give FR-OFL-3's identification of PPP devices
//! (owner O6): each activated connection's current IP interface, PPPoE
//! with its parent device as applied (not the saved profile), any other
//! type not PPPoE. The State asks for a read at each link or address
//! change of a PPP device, so that a line coming up is identified.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc;

use crate::config::Resolved;
use crate::identify::{Block, Identification};
use crate::inbox::Item;
use crate::model::{Family, UplinkId};
use crate::offload::ppp::Finding;
use crate::system::System;

/// The system bus's socket: without it, nothing is read.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const RESOLVED: &str = "org.freedesktop.resolve1";
const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVED_MANAGER: &str = "org.freedesktop.resolve1.Manager";

/// The file sources (design note 12 D11, PK12-D13): Debian's resolvconf
/// records, openresolv's (`keys` in current releases, `interfaces` in
/// older ones and kept by current ones for compatibility), dhcpcd's own
/// when no resolvconf runs, each one file per record named after its
/// interface; pppd's `usepeerdns` file, which names none.
pub const RESOLVCONF_DIR: &str = "/run/resolvconf/interface";
pub const OPENRESOLV_KEYS_DIR: &str = "/run/resolvconf/keys";
pub const OPENRESOLV_DIR: &str = "/run/resolvconf/interfaces";
pub const DHCPCD_DIR: &str = "/run/dhcpcd/hook-state/resolv.conf";
pub const PPP_FILE: &str = "/etc/ppp/resolv.conf";

/// The records' suffixes after an interface's name, as their producers
/// write them (PK12-D18): dhclient's Debian hooks (`.dhclient`,
/// `.ip6.dhclient`), ifupdown (`.inet`, `.inet6`), dhcpcd (`.dhcp`,
/// `.dhcp6`, `.ra`, and `.static` for its configured servers, as ifupdown's
/// `.inet` are), pppd's Debian hook (`.pppd`); openresolv's hooks write the
/// bare name.
pub const SUFFIXES: [&str; 9] = [
    "dhclient",
    "ip6.dhclient",
    "inet",
    "inet6",
    "dhcp",
    "dhcp6",
    "ra",
    "static",
    "pppd",
];

/// A record's bound, the records of one directory, the servers of one
/// source and the devices read.
const RECORD_BYTES: u64 = 16 * 1024;
const RECORDS: usize = 128;
const SERVERS: usize = 16;
const NM_DEVICES: usize = 256;

/// IMPL-12's deadline of each call.
const DEADLINE: Duration = Duration::from_secs(10);

/// How long after a `PropertiesChanged` signal NetworkManager is read again
/// (the signals of one change come together).
const SETTLE: Duration = Duration::from_millis(200);

/// What NetworkManager shows: its connectivity check settings, the PPP
/// devices of its activated connections by interface name, and its devices
/// by IP interface (each `None` when it could not be read).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkManager {
    pub check_available: bool,
    pub check_enabled: bool,
    pub ppp: Option<BTreeMap<String, Finding>>,
    pub devices: Option<BTreeMap<String, Device>>,
}

/// `NMConnectivityState`: the result of NetworkManager's last check on a
/// device and family (NetworkManager 1.16 and later).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Connectivity {
    #[default]
    Unknown,
    None,
    Portal,
    Limited,
    Full,
}

impl Connectivity {
    fn of(v: u32) -> Connectivity {
        match v {
            1 => Connectivity::None,
            2 => Connectivity::Portal,
            3 => Connectivity::Limited,
            4 => Connectivity::Full,
            _ => Connectivity::Unknown,
        }
    }
}

/// A NetworkManager device: its connectivity per family and the DNS
/// servers of its IP configurations.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Device {
    pub ip4: Connectivity,
    pub ip6: Connectivity,
    pub servers: Vec<IpAddr>,
}

impl Device {
    /// FR-PORTAL-3: the device is behind a captive portal (`portal`, never
    /// `limited`, which the kill switch causes, CG-R11).
    pub fn portal(&self) -> bool {
        self.ip4 == Connectivity::Portal || self.ip6 == Connectivity::Portal
    }
}

/// The per-interface records of the file sources, by record name, and
/// pppd's file (FR-COEX-5); a source that could not be read is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Files {
    pub records: BTreeMap<String, Vec<IpAddr>>,
    pub ppp: Option<Vec<IpAddr>>,
}

impl NetworkManager {
    /// FR-KS-13: its connectivity check runs (a URI configured and the
    /// check enabled, CG-R11).
    pub fn checks_connectivity(&self) -> bool {
        self.check_available && self.check_enabled
    }
}

/// The managers as read: `None` when unknown. systemd-resolved's servers
/// by interface index (index 0, the global servers, never attributed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub network_manager: Option<NetworkManager>,
    pub resolved: Option<BTreeMap<u32, Vec<IpAddr>>>,
    pub files: Files,
    /// The reader's generation when the read started ([`Reader::ask_fresh`]).
    pub generation: u64,
}

async fn proxy<'a>(c: &zbus::Connection, path: &'a str, interface: &'a str) -> zbus::Result<zbus::Proxy<'a>> {
    proxy_of(c, NM, path, interface).await
}

/// A proxy for `destination`'s `interface` at `path`, with no property
/// cache (every read asks afresh); also the systemd client's.
pub(crate) async fn proxy_of<'a>(
    c: &zbus::Connection,
    destination: &'a str,
    path: &'a str,
    interface: &'a str,
) -> zbus::Result<zbus::Proxy<'a>> {
    zbus::proxy::Builder::new(c)
        .destination(destination)
        .path(path)
        .interface(interface)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
}

/// NetworkManager's connectivity check settings and PPP devices, and its
/// devices when `devices` asks (online `check-config` needs none).
async fn read(c: &zbus::Connection, devices: bool) -> zbus::Result<NetworkManager> {
    let nm = proxy(c, NM_PATH, NM).await?;
    let ppp = match ppp(c, &nm).await {
        Ok(p) => Some(p),
        Err(e) => {
            tracing::debug!("reading NetworkManager's active connections: {e}");
            None
        }
    };
    let devices = if devices {
        match self::devices(c, &nm).await {
            Ok(d) => Some(d),
            Err(e) => {
                tracing::debug!("reading NetworkManager's devices: {e}");
                None
            }
        }
    } else {
        None
    };
    Ok(NetworkManager {
        check_available: nm.get_property("ConnectivityCheckAvailable").await?,
        check_enabled: nm.get_property("ConnectivityCheckEnabled").await?,
        ppp,
        devices,
    })
}

/// NetworkManager's devices by IP interface (PK12-D12): connectivity per
/// family (unknown before 1.16) and the DNS servers of the device's IPv4
/// (`NameserverData`, `Nameservers` before 1.14) and IPv6 configurations.
/// An IP interface two devices claim is left out.
async fn devices(c: &zbus::Connection, nm: &zbus::Proxy<'_>) -> zbus::Result<BTreeMap<String, Device>> {
    use zbus::OwnedObjectPath;
    let paths: Vec<OwnedObjectPath> = nm.call("GetDevices", &()).await?;
    // Eight devices at a time over the one connection: a host with many
    // devices (containers' veths) is read in a fraction of the time.
    let mut read = Vec::new();
    for chunk in paths[..paths.len().min(NM_DEVICES)].chunks(8) {
        let reads: Vec<_> = chunk.iter().map(|p| device(c, p.as_str())).collect();
        read.extend(futures_util::future::join_all(reads).await);
    }
    let mut found: BTreeMap<String, Option<Device>> = BTreeMap::new();
    // A device read that fails (one removed meanwhile) leaves the others'
    // (PK12-D12, Codex PK12C-C5).
    for (interface, device) in read.into_iter().filter_map(|r| match r {
        Ok(d) => d,
        Err(e) => {
            tracing::debug!("reading a NetworkManager device: {e}");
            None
        }
    }) {
        found.entry(interface).and_modify(|e| *e = None).or_insert(Some(device));
    }
    Ok(found.into_iter().filter_map(|(k, v)| Some((k, v?))).collect())
}

/// One device by its IP interface, `None` without one.
async fn device(c: &zbus::Connection, path: &str) -> zbus::Result<Option<(String, Device)>> {
    use zbus::OwnedObjectPath;
    let d = proxy(c, path, NM_DEVICE).await?;
    let interface: String = d.get_property("IpInterface").await?;
    if interface.is_empty() {
        return Ok(None);
    }
    let connectivity = async |name: &str| {
        d.get_property::<u32>(name)
            .await
            .map_or(Connectivity::Unknown, Connectivity::of)
    };
    let mut servers = Vec::new();
    let ip4: OwnedObjectPath = d.get_property("Ip4Config").await?;
    if ip4.as_str() != "/" {
        servers.extend(ip4_servers(c, ip4.as_str()).await);
    }
    let ip6: OwnedObjectPath = d.get_property("Ip6Config").await?;
    if ip6.as_str() != "/" {
        let cfg = proxy(c, ip6.as_str(), "org.freedesktop.NetworkManager.IP6Config").await?;
        let raw: Vec<Vec<u8>> = cfg.get_property("Nameservers").await.unwrap_or_default();
        servers.extend(ip6_nameservers(&raw));
    }
    servers.truncate(SERVERS);
    let device = Device {
        ip4: connectivity("Ip4Connectivity").await,
        ip6: connectivity("Ip6Connectivity").await,
        servers,
    };
    Ok(Some((interface, device)))
}

/// An IPv4 configuration's servers: `NameserverData` (1.14 and later),
/// else the deprecated `Nameservers` (network byte order).
async fn ip4_servers(c: &zbus::Connection, path: &str) -> Vec<IpAddr> {
    let Ok(cfg) = proxy(c, path, "org.freedesktop.NetworkManager.IP4Config").await else {
        return Vec::new();
    };
    if let Ok(data) = cfg.get_property::<NameserverData>("NameserverData").await {
        return nameserver_data(&data);
    }
    let raw: Vec<u32> = cfg.get_property("Nameservers").await.unwrap_or_default();
    ip4_nameservers(&raw)
}

/// NetworkManager's `NameserverData` property.
type NameserverData = Vec<std::collections::HashMap<String, zbus::OwnedVariant>>;

/// The servers of an IPv6 configuration's `Nameservers`.
fn ip6_nameservers(raw: &[Vec<u8>]) -> impl Iterator<Item = IpAddr> + '_ {
    raw.iter()
        .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .map(IpAddr::from)
}

/// The servers of an IPv4 configuration's `NameserverData`.
fn nameserver_data(data: &NameserverData) -> Vec<IpAddr> {
    data.iter()
        .filter_map(|m| <&str>::try_from(m.get("address")?).ok()?.parse().ok())
        .collect()
}

/// The servers of an IPv4 configuration's deprecated `Nameservers`
/// (network byte order).
fn ip4_nameservers(raw: &[u32]) -> Vec<IpAddr> {
    raw.iter()
        .map(|a| IpAddr::from(std::net::Ipv4Addr::from(u32::from_be(*a))))
        .collect()
}

/// systemd-resolved's per-link servers by interface index (CG-R11):
/// `DNSEx` (v247 and later), else `DNS`; the global ones (index 0) left
/// out.
async fn resolved(c: &zbus::Connection) -> zbus::Result<BTreeMap<u32, Vec<IpAddr>>> {
    let m = proxy_of(c, RESOLVED, RESOLVED_PATH, RESOLVED_MANAGER).await?;
    let entries: Vec<Dns> = match m.get_property::<Vec<DnsEx>>("DNSEx").await {
        Ok(v) => dns_of_dnsex(v),
        Err(_) => m.get_property("DNS").await?,
    };
    Ok(resolved_servers(entries))
}

/// An entry of systemd-resolved's `DNS`: link index, family, address.
type Dns = (i32, i32, Vec<u8>);
/// An entry of its `DNSEx`: the same, then port and server name.
type DnsEx = (i32, i32, Vec<u8>, u16, String);

fn dns_of_dnsex(entries: Vec<DnsEx>) -> Vec<Dns> {
    entries.into_iter().map(|(i, f, a, _, _)| (i, f, a)).collect()
}

/// systemd-resolved's `DNS` entries by link index (the global ones, index
/// 0, left out).
fn resolved_servers(entries: Vec<Dns>) -> BTreeMap<u32, Vec<IpAddr>> {
    let mut out: BTreeMap<u32, Vec<IpAddr>> = BTreeMap::new();
    for (index, _family, address) in entries {
        let Ok(index @ 1..) = u32::try_from(index) else {
            continue;
        };
        let address = match address.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(address.as_slice()).expect("4 bytes")),
            16 => IpAddr::from(<[u8; 16]>::try_from(address.as_slice()).expect("16 bytes")),
            _ => continue,
        };
        let v = out.entry(index).or_default();
        if v.len() < SERVERS && !v.contains(&address) {
            v.push(address);
        }
    }
    out
}

/// The `nameserver` lines of a resolv.conf-format record.
pub(crate) fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "nameserver").then_some(())?;
            // A scoped IPv6 address (`fe80::1%eth0`) is on the link.
            w.next()?.split('%').next()?.parse().ok()
        })
        .take(SERVERS)
        .collect()
}

/// Whether `dir` and every directory above it are directories owned by
/// root that others cannot write, none a symbolic link (PK12-D13, Codex
/// PK12C-C8): nobody but root can replace a record or a directory on the
/// way to it.
fn protected(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    dir.is_absolute()
        && dir
            .ancestors()
            .all(|d| std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0))
}

/// A trusted record (root's, not writable by others, no symbolic link,
/// bounded), its servers; `None` when it is not one.
fn record(path: &Path) -> Option<Vec<IpAddr>> {
    let text = crate::state::file::read_bounded(path, RECORD_BYTES).ok()??;
    Some(nameservers(&String::from_utf8_lossy(&text)))
}

/// The records of the file sources (blocking): each directory's files by
/// name, the first source that has a record of a name keeping it; pppd's
/// file.
pub fn read_files(dirs: &[&Path], ppp: &Path) -> Files {
    let mut records = BTreeMap::new();
    for dir in dirs.iter().filter(|d| protected(d)) {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for e in entries.flatten().take(RECORDS) {
            let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if records.contains_key(&name) {
                continue;
            }
            if let Some(servers) = record(&e.path()) {
                records.insert(name, servers);
            }
        }
    }
    let ppp = ppp.parent().is_some_and(protected).then(|| record(ppp)).flatten();
    Files { records, ppp }
}

/// The file sources at their paths, off the State and the I/O runtime's
/// workers.
async fn files() -> Files {
    tokio::task::spawn_blocking(|| {
        read_files(
            &[
                Path::new(RESOLVCONF_DIR),
                Path::new(OPENRESOLV_KEYS_DIR),
                Path::new(OPENRESOLV_DIR),
                Path::new(DHCPCD_DIR),
            ],
            Path::new(PPP_FILE),
        )
    })
    .await
    .unwrap_or_default()
}

/// The most active connections, and devices of one, read.
const ACTIVE_MAX: usize = 64;
const DEVICES_MAX: usize = 8;

/// `NM_ACTIVE_CONNECTION_STATE_ACTIVATED`.
const ACTIVATED: u32 = 2;

/// A connection's settings as `GetAppliedConnection` returns them.
type Settings = std::collections::HashMap<String, std::collections::HashMap<String, zbus::OwnedVariant>>;

/// A PPPoE connection's `pppoe.parent`, when set.
fn pppoe_parent(applied: &Settings) -> Option<String> {
    applied
        .get("pppoe")
        .and_then(|s| s.get("parent"))
        .and_then(|v| <&str>::try_from(v).ok())
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
}

/// One property value as D-Bus wire bytes (little-endian) of the type
/// selected by `which`, through the conversion its reader applies
/// (`crate::fuzzing`).
pub(crate) fn fuzz_property(which: u8, bytes: &[u8]) {
    use zbus::wire::serialized::{Context, Data};
    let data = Data::new(bytes, Context::new(zbus::wire::LE, 0));
    match which {
        0 => {
            if let Ok((raw, _)) = data.deserialize::<Vec<Vec<u8>>>() {
                let _ = ip6_nameservers(&raw).count();
            }
        }
        1 => {
            if let Ok((d, _)) = data.deserialize::<NameserverData>() {
                let _ = nameserver_data(&d);
            }
        }
        2 => {
            if let Ok((raw, _)) = data.deserialize::<Vec<u32>>() {
                let _ = ip4_nameservers(&raw);
            }
        }
        3 => {
            if let Ok((v, _)) = data.deserialize::<Vec<DnsEx>>() {
                let _ = resolved_servers(dns_of_dnsex(v));
            }
            if let Ok((v, _)) = data.deserialize::<Vec<Dns>>() {
                let _ = resolved_servers(v);
            }
        }
        _ => {
            if let Ok(((applied, _), _)) = data.deserialize::<(Settings, u64)>() {
                let _ = pppoe_parent(&applied);
            }
        }
    }
}

/// The interfaces of NetworkManager's activated connections (FR-OFL-3): a
/// PPPoE connection's over the parent of its applied settings
/// (`pppoe.parent`, else the device it runs on, an Ethernet device);
/// another type's not PPPoE; an interface two connections claim, unknown.
async fn ppp(c: &zbus::Connection, nm: &zbus::Proxy<'_>) -> zbus::Result<BTreeMap<String, Finding>> {
    use zbus::OwnedObjectPath;
    let active: Vec<OwnedObjectPath> = nm.get_property("ActiveConnections").await?;
    let mut found = BTreeMap::new();
    for a in active.iter().take(ACTIVE_MAX) {
        let ac = proxy(c, a.as_str(), "org.freedesktop.NetworkManager.Connection.Active").await?;
        if ac.get_property::<u32>("State").await? != ACTIVATED {
            continue;
        }
        let kind: String = ac.get_property("Type").await?;
        let devices: Vec<OwnedObjectPath> = ac.get_property("Devices").await?;
        for d in devices.iter().take(DEVICES_MAX) {
            let device = proxy(c, d.as_str(), "org.freedesktop.NetworkManager.Device").await?;
            let interface: String = device.get_property("IpInterface").await?;
            if interface.is_empty() {
                continue;
            }
            let finding = if kind == "pppoe" {
                let (applied, _version): (Settings, u64) = device.call("GetAppliedConnection", &(0u32,)).await?;
                let device = match pppoe_parent(&applied) {
                    Some(p) => p,
                    None => device.get_property("Interface").await?,
                };
                Finding::Pppoe { device }
            } else {
                Finding::NotPppoe
            };
            // Connections that disagree on a device make it unknown.
            found
                .entry(interface)
                .and_modify(|f| {
                    if *f != finding {
                        *f = Finding::Unknown;
                    }
                })
                .or_insert(finding);
        }
    }
    Ok(found)
}

/// NetworkManager within the deadline, `None` when unknown.
async fn read_within(c: &zbus::Connection, devices: bool) -> Option<NetworkManager> {
    match tokio::time::timeout(DEADLINE, read(c, devices)).await {
        Ok(Ok(nm)) => Some(nm),
        Ok(Err(e)) => {
            tracing::debug!("reading NetworkManager: {e}");
            None
        }
        Err(_) => {
            tracing::debug!("reading NetworkManager: no answer within {DEADLINE:?}");
            None
        }
    }
}

/// NetworkManager read once (online `check-config`), `None` when unknown.
pub async fn read_once() -> Option<NetworkManager> {
    if !std::path::Path::new(SYSTEM_BUS).exists() {
        return None;
    }
    let c = tokio::time::timeout(DEADLINE, zbus::Connection::system())
        .await
        .ok()?
        .ok()?;
    read_within(&c, false).await
}

/// systemd-resolved's servers within the deadline, `None` when unknown.
async fn resolved_within(c: &zbus::Connection) -> Option<BTreeMap<u32, Vec<IpAddr>>> {
    match tokio::time::timeout(DEADLINE, resolved(c)).await {
        Ok(Ok(r)) => Some(r),
        Ok(Err(e)) => {
            tracing::debug!("reading systemd-resolved's servers: {e}");
            None
        }
        Err(_) => None,
    }
}

/// Everything the bus and the files show.
async fn read_all(c: &zbus::Connection, generation: u64) -> View {
    let (network_manager, resolved, files) = tokio::join!(read_within(c, true), resolved_within(c), files());
    View {
        network_manager,
        resolved,
        files,
        generation,
    }
}

/// The files alone: no bus, or its connection lost (the managers'
/// evidence ends with it, CG-R11).
async fn files_only(generation: u64) -> View {
    View {
        files: files().await,
        generation,
        ..View::default()
    }
}

type Streams = futures_util::stream::SelectAll<zbus::MessageStream>;

/// The streams that call for a new read: the properties of NetworkManager's
/// main interface, its devices and their IP configurations, and
/// systemd-resolved's manager (PK12-D12, CG-R11); the owners of both names.
async fn streams(c: &zbus::Connection) -> zbus::Result<(Streams, Streams)> {
    let mut changed = Vec::new();
    for (sender, interface) in [
        (NM, NM),
        (NM, NM_DEVICE),
        (NM, "org.freedesktop.NetworkManager.IP4Config"),
        (NM, "org.freedesktop.NetworkManager.IP6Config"),
        (RESOLVED, RESOLVED_MANAGER),
    ] {
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(sender)
            .interface("org.freedesktop.DBus.Properties")
            .member("PropertiesChanged")
            .arg(0, interface)
            .build()?;
        changed.push(zbus::MessageStream::for_match_rule(rule, c, std::num::NonZeroUsize::new(64)).await?);
    }
    let mut owner = Vec::new();
    for name in [NM, RESOLVED] {
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")
            .interface("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .arg(0, name)
            .build()?;
        owner.push(zbus::MessageStream::for_match_rule(rule, c, std::num::NonZeroUsize::new(16)).await?);
    }
    Ok((
        futures_util::stream::select_all(changed),
        futures_util::stream::select_all(owner),
    ))
}

/// The reconnection schedule (FR-GRP-1's): every second for 30 s, then
/// every 30 s.
pub(crate) fn backoff(failures: u32) -> Duration {
    if failures < 30 {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(30)
    }
}

/// The State's handle on the reader: asks for reads, each view carrying
/// the generation current when its read started.
pub struct Reader {
    tx: mpsc::Sender<()>,
    generation: Arc<AtomicU64>,
}

impl Reader {
    /// Asks for a read (one already asked: nothing more).
    pub fn ask(&self) {
        let _ = self.tx.try_send(());
    }

    /// Asks for a read whose view carries at least the generation returned:
    /// evidence read before is older (a device recreated meanwhile, Codex
    /// PK12C-C12).
    pub fn ask_fresh(&self) -> u64 {
        let g = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.ask();
        g
    }
}

/// Starts the reader on `handle`.
pub fn spawn(handle: &tokio::runtime::Handle, done: mpsc::Sender<Item>) -> Reader {
    let (tx, rx) = mpsc::channel(1);
    let generation = Arc::new(AtomicU64::new(0));
    handle.spawn(run(rx, done, Arc::clone(&generation)));
    Reader { tx, generation }
}

async fn run(mut asked: mpsc::Receiver<()>, done: mpsc::Sender<Item>, generation: Arc<AtomicU64>) {
    let current = move || generation.load(Ordering::SeqCst);
    // Namespace scenarios run no message bus (design note 12 D11).
    if let Some(path) = crate::test_hooks::managers_file() {
        return test_view(path, asked, done, current).await;
    }
    let mut last: Option<View> = None;
    let mut failures = 0;
    let mut publish = async |v: View| {
        if last.as_ref() != Some(&v) {
            last = Some(v.clone());
            return done.send(Item::Managers(v)).await.is_ok();
        }
        true
    };
    loop {
        let connection = if std::path::Path::new(SYSTEM_BUS).exists() {
            match tokio::time::timeout(DEADLINE, zbus::Connection::system()).await {
                Ok(Ok(c)) => Some(c),
                Ok(Err(e)) => {
                    tracing::debug!("connecting to the system bus: {e}");
                    None
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let Some(c) = connection else {
            if !publish(files_only(current()).await).await {
                return;
            }
            failures += 1;
            tokio::select! {
                () = tokio::time::sleep(backoff(failures)) => {}
                a = asked.recv() => if a.is_none() { return },
            }
            continue;
        };
        let Ok((mut changed, mut owner)) = streams(&c).await else {
            failures += 1;
            tokio::time::sleep(backoff(failures)).await;
            continue;
        };
        failures = 0;
        let mut due = Some(tokio::time::Instant::now());
        loop {
            let wake = due.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                () = tokio::time::sleep_until(wake), if due.is_some() => {
                    due = None;
                    if !publish(read_all(&c, current()).await).await {
                        return;
                    }
                }
                m = changed.next() => match m {
                    Some(Ok(_)) => { due.get_or_insert(tokio::time::Instant::now() + SETTLE); }
                    // The connection is lost: unknown at once, then again.
                    _ => break,
                },
                m = owner.next() => match m {
                    // Only the bus's own signal (Mythos L1: a peer's
                    // unicast copy would force a read at every message).
                    Some(Ok(m)) if !crate::groups::manager::from_bus(&m) => {}
                    Some(Ok(_)) => due = Some(tokio::time::Instant::now()),
                    _ => break,
                },
                a = asked.recv() => match a {
                    Some(()) => due = Some(tokio::time::Instant::now()),
                    None => return,
                },
            }
        }
        if !publish(files_only(current()).await).await {
            return;
        }
    }
}

/// The view a namespace scenario writes (`POLYWAN_TEST_MANAGERS`): JSON
/// with NetworkManager's check settings and devices by IP interface, and
/// systemd-resolved's servers by interface index; any part absent is
/// unknown.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TestView {
    network_manager: Option<TestNetworkManager>,
    resolved: Option<BTreeMap<u32, Vec<IpAddr>>>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TestNetworkManager {
    check_available: bool,
    check_enabled: bool,
    devices: BTreeMap<String, Device>,
}

impl TestView {
    fn view(self) -> View {
        View {
            network_manager: self.network_manager.map(|n| NetworkManager {
                check_available: n.check_available,
                check_enabled: n.check_enabled,
                ppp: None,
                devices: Some(n.devices),
            }),
            resolved: self.resolved,
            files: Files::default(),
            generation: 0,
        }
    }
}

/// The test hook's reader: the control file read every 100 ms and when
/// the State asks, published when it changes; absent or invalid, the view
/// is unknown.
async fn test_view(
    path: std::path::PathBuf,
    mut asked: mpsc::Receiver<()>,
    done: mpsc::Sender<Item>,
    current: impl Fn() -> u64,
) {
    let mut last: Option<View> = None;
    loop {
        let generation = current();
        let v = match std::fs::read(&path) {
            Ok(b) => match serde_json::from_slice::<TestView>(&b) {
                Ok(t) => t.view(),
                Err(e) => {
                    tracing::warn!("the managers' test view: {e}");
                    View::default()
                }
            },
            Err(_) => View::default(),
        };
        let v = View { generation, ..v };
        if last.as_ref() != Some(&v) {
            last = Some(v.clone());
            if done.send(Item::Managers(v)).await.is_err() {
                return;
            }
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
            a = asked.recv() => if a.is_none() { return },
        }
    }
}

/// The uplink a record named `record` belongs to (PK12-D18): exactly one
/// uplink's current interface name, alone or followed by a producer's
/// suffix; none when no name or several fit (dotted names such as VLANs
/// included).
pub fn record_owner<'a>(record: &str, names: impl Iterator<Item = (UplinkId, &'a str)>) -> Option<UplinkId> {
    let mut owner = None;
    for (id, name) in names {
        let fits = record == name
            || record
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix('.'))
                .is_some_and(|suffix| SUFFIXES.contains(&suffix));
        if fits {
            if owner.is_some() {
                return None;
            }
            owner = Some(id);
        }
    }
    owner
}

/// The DNS servers each uplink received, as the sources attribute them
/// (FR-COEX-5): systemd-resolved's by the device's index, NetworkManager's
/// by its IP interface, the records by name ([`record_owner`]), and pppd's
/// file when exactly one PPP link exists and it is an uplink's device.
/// Servers that no source attributes to one uplink are left out.
pub fn attribute(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    view: &View,
) -> BTreeMap<UplinkId, BTreeSet<IpAddr>> {
    let devices: Vec<(UplinkId, &crate::identify::Device)> = cfg
        .uplinks
        .iter()
        .filter_map(|u| Some((u.id, identification.device(Block::Uplink(u.id))?)))
        .collect();
    let mut out: BTreeMap<UplinkId, BTreeSet<IpAddr>> = BTreeMap::new();
    let nm = view.network_manager.as_ref().and_then(|n| n.devices.as_ref());
    for (id, d) in &devices {
        let servers = view
            .resolved
            .as_ref()
            .and_then(|r| r.get(&d.index))
            .into_iter()
            .flatten()
            .chain(
                nm.and_then(|n| n.get(&d.name))
                    .map(|n| &n.servers)
                    .into_iter()
                    .flatten(),
            );
        out.entry(*id).or_default().extend(servers);
    }
    let names = || devices.iter().map(|(id, d)| (*id, d.name.as_str()));
    for (record, servers) in &view.files.records {
        if let Some(id) = record_owner(record, names()) {
            out.entry(id).or_default().extend(servers);
        }
    }
    if let Some(servers) = &view.files.ppp {
        let ppp: Vec<u32> = system.links.values().filter(|l| l.ppp).map(|l| l.index).collect();
        if let [index] = ppp.as_slice()
            && let Some((id, _)) = devices.iter().find(|(_, d)| d.index == *index)
        {
            out.entry(*id).or_default().extend(servers);
        }
    }
    out.retain(|_, v| !v.is_empty());
    out
}

/// Whether `server` is on uplink `index`'s own network: inside a network of
/// one of its addresses, its point-to-point peer, or link-local.
fn on_link(system: &System, index: u32, server: IpAddr) -> bool {
    let link_local = match server {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    };
    link_local
        || crate::detect::discovery::addresses_of(system, index).any(|a| {
            a.peer == Some(server) || (a.peer.is_none() && crate::discover::contains(a.address, a.prefix_len, server))
        })
}

/// Whether the router's own traffic to `server` is kept on `uplink`
/// (FR-COEX-5): the first local policy that matches a DNS query to it (its
/// family, its destination, UDP or any protocol, a port range holding 53)
/// selects only that uplink, by `uplink` with `fallback = "block"` or by a
/// single-tier strategy with `last_resort = "block"`. Every local policy
/// names whose connections it routes, and PolyWAN does not know which
/// program forwards DNS: the first matching policy of any sender counts,
/// as FR-COEX-5 orders them by the server alone (Codex PK12C-C4).
pub fn pinned(cfg: &Resolved, uplink: UplinkId, server: IpAddr) -> bool {
    let family = Family::of(server);
    let Some(p) = cfg
        .local_policies
        .iter()
        .filter(|p| {
            p.family == family
                && p.destination.is_none_or(|d| d.contains(&server))
                && p.destination_port.is_none_or(|(a, b)| a <= 53 && 53 <= b)
                && p.protocol.is_none_or(|pr| pr == crate::config::Protocol::Udp)
        })
        .min_by_key(|p| p.index)
    else {
        return false;
    };
    let Some(s) = cfg.selection(p.selection) else {
        return false;
    };
    let only = s.tiers.len() == 1 && s.tiers[0] == [uplink];
    let blocks = match s.key {
        crate::model::SelectionKey::Uplink(_) => p.terminal,
        crate::model::SelectionKey::Strategy(_) => s.last_resort == Some(crate::config::LastResort::Block),
    };
    only && blocks
}

/// FR-COEX-5's servers: per uplink, those not on its own network and not
/// kept on it ([`pinned`]); only with downlinks.
pub fn unpinned(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    view: &View,
) -> BTreeMap<UplinkId, Vec<IpAddr>> {
    if cfg.downlinks.is_empty() {
        return BTreeMap::new();
    }
    attribute(cfg, identification, system, view)
        .into_iter()
        .filter_map(|(id, servers)| {
            let index = identification.device(Block::Uplink(id))?.index;
            let v: Vec<IpAddr> = servers
                .into_iter()
                .filter(|s| !on_link(system, index, *s) && !pinned(cfg, id, *s))
                .collect();
            (!v.is_empty()).then_some((id, v))
        })
        .collect()
}

/// `provider_resolver_unpinned`'s summary and detail (FR-COEX-5): the first
/// server in the remedy, every one named.
pub fn unpinned_texts(uplink: &str, servers: &[IpAddr]) -> (String, String) {
    let first = servers[0];
    let prefix = crate::netlink::msg::host_len(first);
    let named = servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let (what, is) = if servers.len() == 1 {
        (format!("{first} is a DNS server"), "it")
    } else {
        (format!("{named} are DNS servers"), "them")
    };
    (
        format!("the router's DNS queries to {uplink}'s provider resolver {named} can leave through another line"),
        format!(
            "If a DNS forwarder on this router (dnsmasq, unbound) uses {first}, keep its queries on {uplink} with a local policy: [[policy]] name = \"dns-{uplink}\", scope = \"local\", unit = \"dnsmasq.service\", destination = \"{first}/{prefix}\", uplink = \"{uplink}\", fallback = \"block\" (update it if {uplink}'s DNS server changes{also}). Why: {what} configured on {uplink}; providers' DNS servers often answer only their own customers, and the router's queries to {is} can leave through another line.",
            also = if servers.len() > 1 {
                "; add one destination per server"
            } else {
                ""
            },
        ),
    )
}

/// `connectivity_check_blocked`'s summary and detail (FR-KS-13).
pub const CONNECTIVITY_CHECK_BLOCKED: (&str, &str) = (
    "The desktop may show limited connectivity while the kill switch is on, even when the VPN works; this is harmless.",
    "The desktop may show limited connectivity while the kill switch is on, even when the VPN works; this is harmless. If it bothers you, turn NetworkManager's connectivity check off: create /etc/NetworkManager/conf.d/90-polywan.conf with the two lines [connectivity] and enabled=false, then run nmcli general reload conf. This also stops the desktop and PolyWAN from detecting hotel login pages, even when the kill switch is off; to turn the check back on, delete the file and run nmcli general reload conf again. Why: the kill switch blocks NetworkManager's check, which goes directly through each line, outside the VPN.",
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_needs_a_uri() {
        let mut nm = NetworkManager {
            check_available: false,
            check_enabled: true,
            ppp: None,
            devices: None,
        };
        assert!(!nm.checks_connectivity(), "enabled without a URI (CG-R11)");
        nm.check_available = true;
        assert!(nm.checks_connectivity());
    }

    #[test]
    fn records_belong_to_one_interface() {
        let id = |n| UplinkId::new(n).unwrap();
        let names = [(id(1), "eth0"), (id(2), "eth0.100"), (id(3), "wlan0")];
        let owner = |r: &str| record_owner(r, names.iter().copied());
        assert_eq!(owner("eth0"), Some(id(1)), "openresolv's bare name");
        assert_eq!(owner("eth0.dhclient"), Some(id(1)));
        assert_eq!(owner("eth0.ip6.dhclient"), Some(id(1)));
        assert_eq!(owner("eth0.100.dhcp6"), Some(id(2)), "a dotted VLAN name");
        assert_eq!(owner("eth0.100"), Some(id(2)));
        assert_eq!(owner("wlan0.pppd"), Some(id(3)));
        assert_eq!(owner("eth0.static"), Some(id(1)), "dhcpcd's configured servers");
        assert_eq!(owner("eth0.ipv4ll"), None, "not a source of servers");
        assert_eq!(owner("NetworkManager"), None, "an aggregate");
        assert_eq!(owner("eth1.dhcp"), None);
        // Two readings: refused.
        let twice = [(id(1), "a"), (id(2), "a.inet")];
        assert_eq!(record_owner("a.inet", twice.iter().copied()), None);
    }

    #[test]
    fn nameserver_lines_are_read() {
        let text =
            "# generated\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch example.net\nnameserver bogus\n";
        assert_eq!(
            nameservers(text),
            ["192.0.2.53".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]
        );
    }

    /// FR-COEX-5, AS-98: a provider resolver off the uplink's network and
    /// not kept on it is reported; on its network, or kept by the
    /// remedy's policy, it is not; without downlinks nothing is.
    #[test]
    fn unpinned_resolvers_follow_the_policies() {
        use crate::netlink::msg::{ObservedAddress, ObservedLink};
        let base = "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"fiber\"\ninterface = \"wan0\"\npriority = 1\n[uplink.ipv4]\nnat = \"masquerade\"\n[[uplink]]\nname = \"lte\"\ninterface = \"wan1\"\npriority = 2\n[uplink.ipv4]\nnat = \"masquerade\"\n";
        let mut system = System::default();
        for (index, name) in [(4u32, "wan0"), (5, "wan1"), (6, "lan")] {
            system.links.insert(
                index,
                ObservedLink {
                    index,
                    name: name.into(),
                    up: true,
                    lower_up: true,
                    point_to_point: false,
                    kind: None,
                    ppp: false,
                    mtu: Some(1500),
                    stack: Default::default(),
                    permanent_address: None,
                },
            );
        }
        let address: IpAddr = "198.51.100.2".parse().unwrap();
        system.addresses.insert(
            (4, address),
            ObservedAddress {
                index: 4,
                family: Family::V4,
                address,
                prefix_len: 24,
                peer: None,
                scope: 0,
                flags: netlink_packet_route::address::AddressFlags::empty(),
            },
        );
        let off: IpAddr = "203.0.113.53".parse().unwrap();
        let on: IpAddr = "198.51.100.53".parse().unwrap();
        let view = View {
            network_manager: Some(NetworkManager {
                devices: Some(
                    [(
                        "wan0".to_owned(),
                        Device {
                            servers: vec![off, on],
                            ..Device::default()
                        },
                    )]
                    .into(),
                ),
                ..NetworkManager::default()
            }),
            resolved: Some([(5, vec!["192.0.2.9".parse().unwrap()])].into()),
            files: Files::default(),
            generation: 0,
        };
        let run = |text: &str| {
            let cfg = crate::config::resolved(text);
            let id = crate::identify::identify(&cfg, &system.links, &Default::default());
            unpinned(&cfg, &id, &system, &view)
                .into_iter()
                .map(|(u, v)| (cfg.uplink(u).unwrap().name.clone(), v))
                .collect::<BTreeMap<_, _>>()
        };
        let found = run(base);
        assert_eq!(found["fiber"], [off], "the on-link server is not reported");
        assert_eq!(
            found["lte"],
            ["192.0.2.9".parse::<IpAddr>().unwrap()],
            "resolved's by index"
        );
        let pinned = format!(
            "{base}[[policy]]\nname = \"dns-fiber\"\nscope = \"local\"\nunit = \"dnsmasq.service\"\ndestination = \"203.0.113.53/32\"\nuplink = \"fiber\"\nfallback = \"block\"\n"
        );
        assert!(!run(&pinned).contains_key("fiber"), "the remedy's policy keeps it");
        let falls = pinned.replace("fallback = \"block\"\n", "");
        assert!(run(&falls).contains_key("fiber"), "a falling-through policy does not");
        let icmp = pinned.replace("destination = ", "protocol = \"icmp\"\ndestination = ");
        assert!(
            run(&icmp).contains_key("fiber"),
            "a policy no DNS query matches (Codex PK12C-C4)"
        );
        let other = pinned.replace("uplink = \"fiber\"", "uplink = \"lte\"");
        assert!(run(&other).contains_key("fiber"), "a policy keeping it on another line");
        let host = base
            .replace("[[downlink]]\ninterface = \"lan\"\n", "")
            .replace("nat = \"masquerade\"\n", "");
        assert!(run(&host).is_empty(), "host mode: nothing");
    }
}
