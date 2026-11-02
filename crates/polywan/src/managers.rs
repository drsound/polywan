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
//! unknown, which raises nothing. Package 12 adds the devices'
//! connectivity and systemd-resolved's servers.
//!
//! The active connections give FR-OFL-3's identification of PPP devices
//! (owner O6): each activated connection's current IP interface, PPPoE
//! with its parent device as applied (not the saved profile), any other
//! type not PPPoE. The State asks for a read at each link or address
//! change of a PPP device, so that a line coming up is identified.

use std::collections::BTreeMap;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc;

use crate::inbox::Item;
use crate::offload::ppp::Finding;

/// The system bus's socket: without it, nothing is read.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";

/// IMPL-12's deadline of each call.
const DEADLINE: Duration = Duration::from_secs(10);

/// How long after a `PropertiesChanged` signal NetworkManager is read again
/// (the signals of one change come together).
const SETTLE: Duration = Duration::from_millis(200);

/// What NetworkManager shows: its connectivity check settings, and the
/// PPP devices of its activated connections by interface name (`None` when
/// they could not be read).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkManager {
    pub check_available: bool,
    pub check_enabled: bool,
    pub ppp: Option<BTreeMap<String, Finding>>,
}

impl NetworkManager {
    /// FR-KS-13: its connectivity check runs (a URI configured and the
    /// check enabled, CG-R11).
    pub fn checks_connectivity(&self) -> bool {
        self.check_available && self.check_enabled
    }
}

/// The managers as read: `None` when unknown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub network_manager: Option<NetworkManager>,
}

async fn proxy<'a>(c: &zbus::Connection, path: &'a str, interface: &'a str) -> zbus::Result<zbus::Proxy<'a>> {
    zbus::proxy::Builder::new(c)
        .destination(NM)
        .path(path)
        .interface(interface)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
}

/// NetworkManager's connectivity check settings and PPP devices.
async fn read(c: &zbus::Connection) -> zbus::Result<NetworkManager> {
    let nm = proxy(c, NM_PATH, NM).await?;
    let ppp = match ppp(c, &nm).await {
        Ok(p) => Some(p),
        Err(e) => {
            tracing::debug!("reading NetworkManager's active connections: {e}");
            None
        }
    };
    Ok(NetworkManager {
        check_available: nm.get_property("ConnectivityCheckAvailable").await?,
        check_enabled: nm.get_property("ConnectivityCheckEnabled").await?,
        ppp,
    })
}

/// The most active connections, and devices of one, read.
const ACTIVE_MAX: usize = 64;
const DEVICES_MAX: usize = 8;

/// `NM_ACTIVE_CONNECTION_STATE_ACTIVATED`.
const ACTIVATED: u32 = 2;

/// The interfaces of NetworkManager's activated connections (FR-OFL-3): a
/// PPPoE connection's over the parent of its applied settings
/// (`pppoe.parent`, else the device it runs on, an Ethernet device);
/// another type's not PPPoE; an interface two connections claim, unknown.
async fn ppp(c: &zbus::Connection, nm: &zbus::Proxy<'_>) -> zbus::Result<BTreeMap<String, Finding>> {
    use zbus::{OwnedObjectPath, OwnedVariant};
    type Settings = std::collections::HashMap<String, std::collections::HashMap<String, OwnedVariant>>;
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
                let parent = applied
                    .get("pppoe")
                    .and_then(|s| s.get("parent"))
                    .and_then(|v| <&str>::try_from(v).ok())
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned);
                let device = match parent {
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
async fn read_within(c: &zbus::Connection) -> Option<NetworkManager> {
    match tokio::time::timeout(DEADLINE, read(c)).await {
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
    read_within(&c).await
}

/// The streams that call for a new read: the properties of NetworkManager's
/// main interface, and its name's owner.
async fn streams(c: &zbus::Connection) -> zbus::Result<(zbus::MessageStream, zbus::MessageStream)> {
    let changed = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(NM)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
        .arg(0, NM)
        .build()?;
    let owner = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .arg(0, NM)
        .build()?;
    Ok((
        zbus::MessageStream::for_match_rule(changed, c, std::num::NonZeroUsize::new(64)).await?,
        zbus::MessageStream::for_match_rule(owner, c, std::num::NonZeroUsize::new(16)).await?,
    ))
}

/// The reconnection schedule (FR-GRP-1's): every second for 30 s, then
/// every 30 s.
fn backoff(failures: u32) -> Duration {
    if failures < 30 {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(30)
    }
}

/// Starts the reader on `handle`; the returned sender asks for a read.
pub fn spawn(handle: &tokio::runtime::Handle, done: mpsc::Sender<Item>) -> mpsc::Sender<()> {
    let (tx, rx) = mpsc::channel(1);
    handle.spawn(run(rx, done));
    tx
}

async fn run(mut asked: mpsc::Receiver<()>, done: mpsc::Sender<Item>) {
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
            if !publish(View::default()).await {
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
                    let v = View { network_manager: read_within(&c).await };
                    if !publish(v).await {
                        return;
                    }
                }
                m = changed.next() => match m {
                    Some(Ok(_)) => { due.get_or_insert(tokio::time::Instant::now() + SETTLE); }
                    // The connection is lost: unknown at once, then again.
                    _ => break,
                },
                m = owner.next() => match m {
                    Some(Ok(_)) => due = Some(tokio::time::Instant::now()),
                    _ => break,
                },
                a = asked.recv() => match a {
                    Some(()) => due = Some(tokio::time::Instant::now()),
                    None => return,
                },
            }
        }
        if !publish(View::default()).await {
            return;
        }
    }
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
        };
        assert!(!nm.checks_connectivity(), "enabled without a URI (CG-R11)");
        nm.check_available = true;
        assert!(nm.checks_connectivity());
    }
}
