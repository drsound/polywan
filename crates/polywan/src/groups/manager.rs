//! The system manager connection (FR-GRP-1, design note 14 D7 as settled
//! on 2026-11-12, SPEC 8d60caa): one connection to systemd through the
//! system message bus, of its own (package 12's read-only reader keeps
//! its own), subscribed to the manager's signals. It resolves the units
//! the groups task watches (`LoadUnit`, then the unit's `Id`, `Names`,
//! `LoadState`, `ActiveState` and its `ControlGroup`) and publishes them
//! whenever they may have changed:
//!
//! - the match rules are installed, and `Subscribe()` called, before the
//!   first enumeration, so that no change between the two is missed (C3);
//! - `JobRemoved`, `UnitNew` and `UnitRemoved` dirty the unit they name,
//!   `PropertiesChanged` under `/org/freedesktop/systemd1/unit/` the unit
//!   of that object, `Reloading(false)` every unit; the dirtied units are
//!   read again after a short settling time (F9), signals being triggers,
//!   never data;
//! - a new owner of `org.freedesktop.systemd1` (a re-execution) is
//!   subscribed again and every unit read again; a closed connection (a
//!   restart of the bus) is reconnected every second for 30 s, then every
//!   30 s, and every unit read again;
//! - every call has a 10 s deadline (IMPL-4, IMPL-12): the task runs on the
//!   I/O runtime, never on the routing executor.
//!
//! An absent bus socket is reported as such ([`Link::NoBus`]): at startup
//! and reload it is a missing prerequisite of the groups selected by
//! `unit` (FR-GRP-1, Availability); a bus or manager that does not answer
//! is [`Link::Unreachable`], transient. The attachments already made stay
//! whatever the link does: the groups task acts only on resolutions made
//! while connected.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::{mpsc, oneshot};

/// The system bus's socket (`--system`'s default address).
pub const BUS_SOCKET: &str = crate::managers::SYSTEM_BUS;

/// The deadline of every call (FR-GRP-1: D-Bus calls run with a 10 s
/// deadline).
pub const DEADLINE: Duration = Duration::from_secs(10);

/// How long dirtied units settle before they are read again (F9).
const SETTLE: Duration = Duration::from_millis(100);

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT: &str = "org.freedesktop.systemd1.Unit";
const UNIT_PATHS: &str = "/org/freedesktop/systemd1/unit";

/// Whether the system bus's socket exists (FR-GRP-1: an absent socket is a
/// missing prerequisite; a stopped socket unit keeps its path by default).
pub fn bus_present() -> bool {
    Path::new(BUS_SOCKET).exists()
}

/// A unit as the system manager reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// The unit's own name: an alias resolves to the unit it names.
    pub id: String,
    /// Every name of the unit, its aliases included.
    pub names: Vec<String>,
    /// `loaded`, `not-found`, `masked`, `error`, …
    pub load_state: String,
    /// `active`, `activating`, `deactivating`, `inactive`, `failed`, …
    pub active_state: String,
    /// The unit's control group, relative to the hierarchy's root
    /// (`/system.slice/NAME.service`); `None` when the manager reports
    /// none (empty: not attachable now, never the root).
    pub control_group: Option<String>,
    /// The kernel's ID of that control group as the manager reports it
    /// (`ControlGroupId`, 0 when it reports none): never an identity (it
    /// can be stale, FR-GRP-1), only what tells a control group recreated
    /// at the same path, so that a restart is published although the path
    /// and the state read the same.
    pub control_group_id: u64,
}

impl Unit {
    /// Whether the manager knows the unit (FR-GRP-2: "a service the system
    /// manager does not know is accepted with a warning").
    pub fn known(&self) -> bool {
        self.load_state != "not-found"
    }
}

/// The connection's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// The bus's socket does not exist.
    NoBus,
    /// The bus or the manager does not answer (transient), or the
    /// connection is being made.
    Unreachable,
    /// Connected and subscribed: the units are current.
    Connected,
}

/// What the task publishes: the link, and while connected the watched
/// units, each resolved or with the reason its resolution failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Units {
    pub link: Link,
    pub units: BTreeMap<String, Result<Unit, String>>,
}

enum Command {
    Watch(BTreeSet<String>),
    Resync,
    Resolve(String, oneshot::Sender<Result<Unit, String>>),
    Reload(oneshot::Sender<Result<(), String>>),
}

/// The groups task's handle on the connection.
#[derive(Clone)]
pub struct Manager {
    tx: mpsc::Sender<Command>,
}

impl Manager {
    /// Starts the connection's task on `handle`; it publishes on `out`.
    pub fn spawn(handle: &tokio::runtime::Handle, out: mpsc::Sender<Units>) -> Manager {
        let (tx, rx) = mpsc::channel(16);
        handle.spawn(run(rx, out));
        Manager { tx }
    }

    /// Sets the units to watch (by the names the configuration gives).
    pub async fn watch(&self, names: BTreeSet<String>) {
        let _ = self.tx.send(Command::Watch(names)).await;
    }

    /// Reads every watched unit again (full reconciliations, FR-GRP-1's
    /// "resynchronises from a full enumeration").
    pub fn resync(&self) {
        let _ = self.tx.try_send(Command::Resync);
    }

    /// Resolves `name` afresh (a handshake's request, F2); fails at once
    /// when not connected.
    pub async fn resolve(&self, name: String) -> Result<Unit, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Resolve(name, tx))
            .await
            .map_err(|_| "the system manager connection ended".to_owned())?;
        rx.await.map_err(|_| "the system manager connection ended".to_owned())?
    }

    /// `Manager.Reload()` (FR-GRP-2), answered once the manager re-read its
    /// units.
    pub async fn reload(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Reload(tx))
            .await
            .map_err(|_| "the system manager connection ended".to_owned())?;
        rx.await.map_err(|_| "the system manager connection ended".to_owned())?
    }
}

/// The reconnection schedule of FR-GRP-1: every second for 30 s, then
/// every 30 s.
fn backoff(failures: u32) -> Duration {
    if failures < 30 {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(30)
    }
}

async fn within<T>(what: &str, f: impl std::future::Future<Output = zbus::Result<T>>) -> Result<T, String> {
    match tokio::time::timeout(DEADLINE, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer within {} s", DEADLINE.as_secs())),
    }
}

async fn proxy<'a>(c: &zbus::Connection, path: &'a str, interface: &'a str) -> zbus::Result<zbus::Proxy<'a>> {
    zbus::proxy::Builder::new(c)
        .destination(SYSTEMD)
        .path(path)
        .interface(interface)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
}

/// The interface that carries a unit's `ControlGroup`, by its type.
fn typed_interface(id: &str) -> Option<&'static str> {
    if id.ends_with(".service") {
        Some("org.freedesktop.systemd1.Service")
    } else if id.ends_with(".slice") {
        Some("org.freedesktop.systemd1.Slice")
    } else if id.ends_with(".scope") {
        Some("org.freedesktop.systemd1.Scope")
    } else {
        None
    }
}

/// Resolves one unit, with its object path.
async fn resolve(c: &zbus::Connection, name: &str) -> Result<(String, Unit), String> {
    let manager = within("the system manager", proxy(c, MANAGER_PATH, MANAGER)).await?;
    let path: zbus::OwnedObjectPath = within(&format!("LoadUnit({name})"), manager.call("LoadUnit", &(name,))).await?;
    let unit = within(name, proxy(c, path.as_str(), UNIT)).await?;
    let id: String = within(name, unit.get_property("Id")).await?;
    let names: Vec<String> = within(name, unit.get_property("Names")).await?;
    let load_state: String = within(name, unit.get_property("LoadState")).await?;
    let active_state: String = within(name, unit.get_property("ActiveState")).await?;
    let (control_group, control_group_id) = match typed_interface(&id) {
        Some(interface) if load_state != "not-found" => {
            let typed = within(name, proxy(c, path.as_str(), interface)).await?;
            let cg: String = within(name, typed.get_property("ControlGroup")).await?;
            let cg_id: u64 = within(name, typed.get_property("ControlGroupId")).await.unwrap_or(0);
            // Empty or the root: not attachable now (FR-GRP-1).
            ((!cg.is_empty() && cg != "/").then_some(cg), cg_id)
        }
        _ => (None, 0),
    };
    Ok((
        path.as_str().to_owned(),
        Unit {
            id,
            names,
            load_state,
            active_state,
            control_group,
            control_group_id,
        },
    ))
}

/// `polywan.service` as the system manager reports it: its `LoadState`,
/// `ActiveState` and whether a job is pending (`attach`'s decision while
/// the daemon does not answer, FR-GRP-2). Bounded by 3 s, so that the
/// client's 30 s of retries keep their pace.
pub async fn daemon_unit_state() -> Result<(String, String, bool), String> {
    let ask = async {
        let c = zbus::Connection::system()
            .await
            .map_err(|e| format!("the system bus: {e}"))?;
        let manager = proxy(&c, MANAGER_PATH, MANAGER).await.map_err(|e| e.to_string())?;
        let path: zbus::OwnedObjectPath = manager
            .call("LoadUnit", &("polywan.service",))
            .await
            .map_err(|e| format!("LoadUnit(polywan.service): {e}"))?;
        let unit = proxy(&c, path.as_str(), UNIT).await.map_err(|e| e.to_string())?;
        let load: String = unit.get_property("LoadState").await.map_err(|e| e.to_string())?;
        let active: String = unit.get_property("ActiveState").await.map_err(|e| e.to_string())?;
        let (job, _): (u32, zbus::OwnedObjectPath) = unit.get_property("Job").await.map_err(|e| e.to_string())?;
        Ok::<_, String>((load, active, job != 0))
    };
    tokio::time::timeout(Duration::from_secs(3), ask)
        .await
        .map_err(|_| "no answer within 3 s".to_owned())?
}

type Streams = futures_util::stream::SelectAll<zbus::MessageStream>;

/// The manager's signals (with the units' properties) and the owner of its
/// name, installed before `Subscribe()` and the enumeration (C3).
async fn streams(c: &zbus::Connection) -> zbus::Result<(Streams, zbus::MessageStream)> {
    let mut signals = Vec::new();
    for member in ["JobRemoved", "UnitNew", "UnitRemoved", "Reloading"] {
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(SYSTEMD)
            .path(MANAGER_PATH)
            .interface(MANAGER)
            .member(member)
            .build()?;
        signals.push(zbus::MessageStream::for_match_rule(rule, c, std::num::NonZeroUsize::new(256)).await?);
    }
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(SYSTEMD)
        .path_namespace(UNIT_PATHS)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
        .build()?;
    signals.push(zbus::MessageStream::for_match_rule(rule, c, std::num::NonZeroUsize::new(1024)).await?);
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .arg(0, SYSTEMD)
        .build()?;
    let owner = zbus::MessageStream::for_match_rule(rule, c, std::num::NonZeroUsize::new(16)).await?;
    Ok((futures_util::stream::select_all(signals), owner))
}

async fn subscribe(c: &zbus::Connection) -> Result<(), String> {
    let manager = within("the system manager", proxy(c, MANAGER_PATH, MANAGER)).await?;
    within("Subscribe", manager.call::<_, _, ()>("Subscribe", &())).await
}

/// What a signal dirties.
#[derive(Debug, PartialEq, Eq)]
enum Dirt {
    Nothing,
    All,
    Unit(String),
    Object(String),
}

fn dirt(m: &zbus::Message) -> Dirt {
    let header = m.header();
    let member = header.member().map(|m| m.as_str().to_owned()).unwrap_or_default();
    let body = m.body();
    match member.as_str() {
        "JobRemoved" => match body.deserialize::<(u32, zbus::ObjectPath<'_>, String, String)>() {
            Ok((_, _, unit, _)) => Dirt::Unit(unit),
            Err(_) => Dirt::All,
        },
        "UnitNew" | "UnitRemoved" => match body.deserialize::<(String, zbus::ObjectPath<'_>)>() {
            Ok((unit, _)) => Dirt::Unit(unit),
            Err(_) => Dirt::All,
        },
        "Reloading" => match body.deserialize::<bool>() {
            Ok(true) => Dirt::Nothing,
            _ => Dirt::All,
        },
        "PropertiesChanged" => match header.path() {
            Some(p) => Dirt::Object(p.as_str().to_owned()),
            None => Dirt::Nothing,
        },
        _ => Dirt::Nothing,
    }
}

/// The watched units and what is known of them while connected.
#[derive(Default)]
struct Watched {
    names: BTreeSet<String>,
    units: BTreeMap<String, Result<Unit, String>>,
    /// Object path → watched names, from `LoadUnit`.
    paths: BTreeMap<String, BTreeSet<String>>,
    dirty: BTreeSet<String>,
    all: bool,
}

impl Watched {
    fn mark(&mut self, d: Dirt) -> bool {
        match d {
            Dirt::Nothing => return false,
            Dirt::All => self.all = true,
            Dirt::Unit(u) => {
                let hit: Vec<String> = self
                    .names
                    .iter()
                    .filter(|n| {
                        **n == u
                            || self
                                .units
                                .get(*n)
                                .is_some_and(|r| r.as_ref().is_ok_and(|x| x.id == u || x.names.contains(&u)))
                    })
                    .cloned()
                    .collect();
                if hit.is_empty() {
                    return false;
                }
                self.dirty.extend(hit);
            }
            Dirt::Object(p) => match self.paths.get(&p) {
                Some(names) => self.dirty.extend(names.iter().cloned()),
                None => return false,
            },
        }
        true
    }

    async fn read(&mut self, c: &zbus::Connection) {
        let names: Vec<String> = if std::mem::take(&mut self.all) {
            self.dirty.clear();
            self.names.iter().cloned().collect()
        } else {
            std::mem::take(&mut self.dirty).into_iter().collect()
        };
        for name in names {
            if !self.names.contains(&name) {
                continue;
            }
            let r = resolve(c, &name).await;
            self.paths.retain(|_, n| {
                n.remove(&name);
                !n.is_empty()
            });
            match r {
                Ok((path, unit)) => {
                    self.paths.entry(path).or_default().insert(name.clone());
                    self.units.insert(name, Ok(unit));
                }
                Err(e) => {
                    self.units.insert(name, Err(e));
                }
            }
        }
    }

    fn snapshot(&self) -> Units {
        Units {
            link: Link::Connected,
            units: self.units.clone(),
        }
    }
}

async fn run(mut commands: mpsc::Receiver<Command>, out: mpsc::Sender<Units>) {
    let mut watched = Watched::default();
    let mut last: Option<Units> = None;
    let mut failures = 0u32;
    macro_rules! publish {
        ($u:expr) => {{
            let u: Units = $u;
            if last.as_ref() != Some(&u) {
                last = Some(u.clone());
                if out.send(u).await.is_err() {
                    return;
                }
            }
        }};
    }
    // Commands while not connected: watched names kept, resolutions and
    // reloads refused at once.
    let disconnected = |c: Command, watched: &mut Watched| match c {
        Command::Watch(n) => watched.names = n,
        Command::Resync => {}
        Command::Resolve(_, tx) => {
            let _ = tx.send(Err("the system manager is not reachable".into()));
        }
        Command::Reload(tx) => {
            let _ = tx.send(Err("the system manager is not reachable".into()));
        }
    };
    loop {
        watched.units.clear();
        watched.paths.clear();
        let link = if bus_present() { Link::Unreachable } else { Link::NoBus };
        let connection = if link == Link::NoBus {
            None
        } else {
            match within("the system bus", zbus::Connection::system()).await {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::debug!("{e}");
                    None
                }
            }
        };
        let ready = match connection {
            Some(c) => match streams(&c).await {
                Ok(s) => match subscribe(&c).await {
                    Ok(()) => Some((c, s)),
                    Err(e) => {
                        tracing::debug!("{e}");
                        None
                    }
                },
                Err(e) => {
                    tracing::debug!("installing the system manager's match rules: {e}");
                    None
                }
            },
            None => None,
        };
        let Some((c, (mut signals, mut owner))) = ready else {
            publish!(Units {
                link,
                units: BTreeMap::new(),
            });
            failures = failures.saturating_add(1);
            let wake = tokio::time::Instant::now() + backoff(failures);
            loop {
                tokio::select! {
                    () = tokio::time::sleep_until(wake) => break,
                    c = commands.recv() => match c {
                        Some(c) => disconnected(c, &mut watched),
                        None => return,
                    },
                }
            }
            continue;
        };
        if failures > 0 {
            tracing::info!("connected to the system manager through the system bus");
        }
        watched.all = true;
        let mut due = Some(tokio::time::Instant::now());
        let lost = loop {
            let wake = due.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                () = tokio::time::sleep_until(wake), if due.is_some() => {
                    due = None;
                    watched.read(&c).await;
                    publish!(watched.snapshot());
                }
                m = signals.next() => match m {
                    Some(Ok(m)) => if watched.mark(dirt(&m)) {
                        due.get_or_insert(tokio::time::Instant::now() + SETTLE);
                    },
                    Some(Err(e)) => break format!("reading the system manager's signals: {e}"),
                    None => break "the system bus closed the connection".to_owned(),
                },
                m = owner.next() => match m {
                    Some(Ok(m)) => {
                        let new_owner = m
                            .body()
                            .deserialize::<(String, String, String)>()
                            .map(|(_, _, n)| n)
                            .unwrap_or_default();
                        if new_owner.is_empty() {
                            // The manager left the bus: unknown until it is
                            // back (a re-execution takes its name again).
                            watched.units.clear();
                            publish!(Units { link: Link::Unreachable, units: BTreeMap::new() });
                            due = None;
                        } else {
                            // FR-GRP-1: a re-execution: subscribe again and
                            // resolve every unit again.
                            if let Err(e) = subscribe(&c).await {
                                break e;
                            }
                            tracing::info!("the system manager was re-executed: subscribed again");
                            watched.all = true;
                            due = Some(tokio::time::Instant::now());
                        }
                    }
                    _ => break "the system bus closed the connection".to_owned(),
                },
                cmd = commands.recv() => match cmd {
                    Some(Command::Watch(names)) => {
                        let new: Vec<String> = names.difference(&watched.names).cloned().collect();
                        watched.units.retain(|n, _| names.contains(n));
                        watched.paths.retain(|_, n| {
                            n.retain(|x| names.contains(x));
                            !n.is_empty()
                        });
                        watched.names = names;
                        if !new.is_empty() {
                            watched.dirty.extend(new);
                            due = Some(tokio::time::Instant::now());
                        } else {
                            publish!(watched.snapshot());
                        }
                    }
                    Some(Command::Resync) => {
                        watched.all = true;
                        due = Some(tokio::time::Instant::now());
                    }
                    Some(Command::Resolve(name, tx)) => {
                        let _ = tx.send(resolve(&c, &name).await.map(|(_, u)| u));
                    }
                    Some(Command::Reload(tx)) => {
                        let r = match proxy(&c, MANAGER_PATH, MANAGER).await {
                            Ok(m) => {
                                // A reload takes its time; the reply comes
                                // once the units were re-read.
                                match tokio::time::timeout(Duration::from_secs(90), m.call::<_, _, ()>("Reload", &())).await {
                                    Ok(r) => r.map_err(|e| format!("Manager.Reload(): {e}")),
                                    Err(_) => Err("Manager.Reload(): no answer within 90 s".to_owned()),
                                }
                            }
                            Err(e) => Err(format!("the system manager: {e}")),
                        };
                        let _ = tx.send(r);
                    }
                    None => return,
                },
            }
        };
        tracing::warn!("the system manager connection was lost ({lost}); reconnecting");
        publish!(Units {
            link: Link::Unreachable,
            units: BTreeMap::new(),
        });
        failures = 1;
        tokio::time::sleep(backoff(failures)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(id: &str, names: &[&str]) -> Result<Unit, String> {
        Ok(Unit {
            id: id.into(),
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            load_state: "loaded".into(),
            active_state: "active".into(),
            control_group: Some(format!("/system.slice/{id}")),
            control_group_id: 0,
        })
    }

    #[test]
    fn signals_dirty_the_units_they_name_aliases_included() {
        let mut w = Watched {
            names: ["a.service".to_owned(), "alias.service".to_owned()].into(),
            ..Watched::default()
        };
        w.units.insert("a.service".into(), unit("a.service", &["a.service"]));
        w.units.insert(
            "alias.service".into(),
            unit("real.service", &["real.service", "alias.service"]),
        );
        w.paths.insert(
            "/org/freedesktop/systemd1/unit/a_2eservice".into(),
            ["a.service".to_owned()].into(),
        );
        assert!(!w.mark(Dirt::Unit("other.service".into())));
        assert!(w.mark(Dirt::Unit("real.service".into())));
        assert_eq!(w.dirty, ["alias.service".to_owned()].into());
        assert!(w.mark(Dirt::Object("/org/freedesktop/systemd1/unit/a_2eservice".into())));
        assert!(w.dirty.contains("a.service"));
        assert!(!w.mark(Dirt::Object("/org/freedesktop/systemd1/unit/b_2eservice".into())));
        assert!(!w.mark(Dirt::Nothing));
        assert!(w.mark(Dirt::All) && w.all);
    }

    #[test]
    fn the_reconnection_follows_fr_grp_1() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(29), Duration::from_secs(1));
        assert_eq!(backoff(30), Duration::from_secs(30));
    }

    #[test]
    fn control_groups_come_from_the_units_type() {
        assert_eq!(typed_interface("a.service"), Some("org.freedesktop.systemd1.Service"));
        assert_eq!(typed_interface("a.slice"), Some("org.freedesktop.systemd1.Slice"));
        assert_eq!(typed_interface("a.socket"), None);
    }
}
