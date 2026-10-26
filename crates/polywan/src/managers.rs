//! The managers' reader (design note `core-gate-nm-reader.md`, settled at
//! the core gate; design note 9 D14): a read-only connection to the system
//! message bus, when one exists, reads NetworkManager's connectivity check
//! settings (FR-KS-13) and its active connections, the evidence that names
//! a VPN (FR-KS-9). It runs in its own task on the I/O runtime and feeds
//! the State's inbox; it never delays readiness or a pass. NetworkManager
//! is read whole at the start, when its name changes owner, on every
//! reconnection, when the State asks (full reconciliations), and shortly
//! after any of its `PropertiesChanged` signals; no method that changes
//! state is ever called. A missing bus, an absent NetworkManager, a failed
//! call or an expired deadline make the view unknown, which raises
//! nothing. Strings and lists are bounded before they are kept. Package 12
//! adds the devices' connectivity and systemd-resolved's servers.

use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc;
use zbus::OwnedObjectPath;

use crate::inbox::Item;

/// The system bus's socket: without it, nothing is read.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";

/// IMPL-12's deadline of each call.
const DEADLINE: Duration = Duration::from_secs(10);

/// How long after a `PropertiesChanged` signal NetworkManager is read again
/// (the signals of one change come together).
const SETTLE: Duration = Duration::from_millis(200);

/// At most this many active connections and devices per connection are
/// kept, and this many bytes of a name.
const CONNECTIONS: usize = 64;
const DEVICES: usize = 16;
const NAME_BYTES: usize = 64;

/// One of NetworkManager's active connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Active {
    /// The profile's name, sanitised and bounded.
    pub id: String,
    /// `vpn`, `wireguard`, `802-3-ethernet`, …
    pub kind: String,
    pub vpn: bool,
    /// `NM_ACTIVE_CONNECTION_STATE_*`: 1 activating, 2 activated.
    pub state: u32,
    /// Its devices' interface names.
    pub devices: Vec<String>,
}

/// What NetworkManager shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkManager {
    pub check_available: bool,
    pub check_enabled: bool,
    pub active: Vec<Active>,
}

impl NetworkManager {
    /// FR-KS-13: its connectivity check runs (a URI configured and the
    /// check enabled, CG-R11).
    pub fn checks_connectivity(&self) -> bool {
        self.check_available && self.check_enabled
    }

    /// The VPN connections it is activating or has activated.
    pub fn vpns(&self) -> impl Iterator<Item = &Active> {
        self.active
            .iter()
            .filter(|a| (a.vpn || a.kind == "wireguard") && matches!(a.state, 1 | 2))
    }
}

/// The managers as read: `None` when unknown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub network_manager: Option<NetworkManager>,
}

/// Printable ASCII, at most [`NAME_BYTES`].
fn bounded(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(NAME_BYTES)
        .collect()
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

/// NetworkManager, read whole.
async fn read(c: &zbus::Connection) -> zbus::Result<NetworkManager> {
    let nm = proxy(c, NM_PATH, NM).await?;
    let mut out = NetworkManager {
        check_available: nm.get_property("ConnectivityCheckAvailable").await?,
        check_enabled: nm.get_property("ConnectivityCheckEnabled").await?,
        active: Vec::new(),
    };
    let paths: Vec<OwnedObjectPath> = nm.get_property("ActiveConnections").await?;
    for p in paths.iter().take(CONNECTIONS) {
        let a = proxy(c, p.as_str(), ACTIVE).await?;
        let devices: Vec<OwnedObjectPath> = a.get_property("Devices").await?;
        let mut names = Vec::new();
        for d in devices.iter().take(DEVICES) {
            let name: String = proxy(c, d.as_str(), DEVICE).await?.get_property("Interface").await?;
            names.push(bounded(&name));
        }
        out.active.push(Active {
            id: bounded(&a.get_property::<String>("Id").await?),
            kind: bounded(&a.get_property::<String>("Type").await?),
            vpn: a.get_property("Vpn").await?,
            state: a.get_property("State").await?,
            devices: names,
        });
    }
    Ok(out)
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

/// The streams that call for a new read: NetworkManager's properties, and
/// its name's owner.
async fn streams(c: &zbus::Connection) -> zbus::Result<(zbus::MessageStream, zbus::MessageStream)> {
    let changed = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(NM)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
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

#[cfg(test)]
mod tests {
    use super::*;

    fn active(kind: &str, vpn: bool, state: u32) -> Active {
        Active {
            id: "office".into(),
            kind: kind.into(),
            vpn,
            state,
            devices: vec!["tun0".into()],
        }
    }

    #[test]
    fn the_check_needs_a_uri_and_vpns_are_activating_or_active() {
        let mut nm = NetworkManager {
            check_available: false,
            check_enabled: true,
            active: vec![
                active("vpn", true, 1),
                active("wireguard", false, 2),
                active("vpn", true, 4),
                active("802-3-ethernet", false, 2),
            ],
        };
        assert!(!nm.checks_connectivity(), "enabled without a URI (CG-R11)");
        nm.check_available = true;
        assert!(nm.checks_connectivity());
        assert_eq!(nm.vpns().count(), 2, "deactivated and ethernet left out");
        assert_eq!(bounded("tun\u{7}0 office ü"), "tun0 office ");
        assert_eq!(bounded(&"x".repeat(100)).len(), NAME_BYTES);
    }
}
