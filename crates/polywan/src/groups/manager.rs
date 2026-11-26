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
use tokio::sync::{mpsc, oneshot, watch};

use crate::managers::backoff;

/// The system bus's socket (`--system`'s default address).
pub const BUS_SOCKET: &str = crate::managers::SYSTEM_BUS;

/// The deadline of every call (FR-GRP-1: D-Bus calls run with a 10 s
/// deadline).
pub const DEADLINE: Duration = Duration::from_secs(10);

/// How long dirtied units settle before they are read again (F9).
const SETTLE: Duration = Duration::from_millis(100);

pub(super) const SYSTEMD: &str = "org.freedesktop.systemd1";
pub(super) const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
pub(super) const MANAGER: &str = "org.freedesktop.systemd1.Manager";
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
    /// Counts the manager's reloads (`Reloading(false)`) and the
    /// connections since the start: a change asks the groups task to read
    /// the effective handshakes again, also after a reload PolyWAN did not
    /// trigger (FR-GRP-2).
    pub reloads: u64,
}

/// A unit's `ExecStartPreEx` entries and its `DropInPaths` (D10).
pub type Handshake = (Vec<super::effective::Exec>, Vec<String>);

enum Command {
    Watch(BTreeSet<String>),
    Resync,
    /// A handshake's resolution, with when it was asked (its queue wait is
    /// logged).
    Resolve(String, tokio::time::Instant, oneshot::Sender<Result<Unit, String>>),
    Reload(oneshot::Sender<Result<(), String>>),
    Handshakes(
        Vec<String>,
        oneshot::Sender<Result<BTreeMap<String, Handshake>, String>>,
    ),
}

/// The groups task's handle on the connection.
#[derive(Clone)]
pub struct Manager {
    tx: mpsc::Sender<Command>,
}

impl Manager {
    /// Starts the connection's task on `handle`; it publishes on `out`.
    pub fn spawn(handle: &tokio::runtime::Handle, out: watch::Sender<Option<Units>>) -> Manager {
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
        // The queue's time from the send on, as the logs report it.
        self.ask(|tx| Command::Resolve(name, tokio::time::Instant::now(), tx))
            .await
    }

    /// The effective handshakes of those of `names` the manager knows, each
    /// read afresh; fails at once when not connected.
    pub async fn handshakes(&self, names: Vec<String>) -> Result<BTreeMap<String, Handshake>, String> {
        self.ask(|tx| Command::Handshakes(names, tx)).await
    }

    /// `Manager.Reload()` (FR-GRP-2), answered once the manager re-read its
    /// units.
    pub async fn reload(&self) -> Result<(), String> {
        self.ask(Command::Reload).await
    }

    /// Sends the command `command` builds around its reply channel and
    /// waits for the answer.
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<Result<T, String>>) -> Command) -> Result<T, String> {
        const ENDED: &str = "the system manager connection ended";
        let (tx, rx) = oneshot::channel();
        self.tx.send(command(tx)).await.map_err(|_| ENDED.to_owned())?;
        rx.await.map_err(|_| ENDED.to_owned())?
    }
}

async fn within<T>(what: &str, f: impl std::future::Future<Output = zbus::Result<T>>) -> Result<T, String> {
    match tokio::time::timeout(DEADLINE, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer within {} s", DEADLINE.as_secs())),
    }
}

pub(super) async fn proxy<'a>(
    c: &zbus::Connection,
    path: &'a str,
    interface: &'a str,
) -> zbus::Result<zbus::Proxy<'a>> {
    crate::managers::proxy_of(c, SYSTEMD, path, interface).await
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

/// The object path of unit `name` (`LoadUnit`, which loads it if needed).
async fn load_unit(c: &zbus::Connection, name: &str) -> Result<zbus::OwnedObjectPath, String> {
    let manager = within("the system manager", proxy(c, MANAGER_PATH, MANAGER)).await?;
    within(&format!("LoadUnit({name})"), manager.call("LoadUnit", &(name,))).await
}

/// The slowest call of a sequence, for the debug lines that time the
/// manager's answers.
#[derive(Default)]
struct Slowest {
    what: &'static str,
    took: Duration,
}

impl Slowest {
    async fn time<T>(&mut self, what: &'static str, f: impl std::future::Future<Output = T>) -> T {
        let start = tokio::time::Instant::now();
        let v = f.await;
        let took = start.elapsed();
        if took > self.took {
            *self = Slowest { what, took };
        }
        v
    }
}

impl std::fmt::Display for Slowest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "slowest {} {} ms", self.what, self.took.as_millis())
    }
}

/// Resolves one unit, with its object path.
async fn resolve(c: &zbus::Connection, name: &str) -> Result<(String, Unit), String> {
    resolve_timed(c, name, &mut Slowest::default()).await
}

/// [`resolve`], its slowest call kept in `slow`.
async fn resolve_timed(c: &zbus::Connection, name: &str, slow: &mut Slowest) -> Result<(String, Unit), String> {
    let path = slow.time("LoadUnit", load_unit(c, name)).await?;
    let unit = within(name, proxy(c, path.as_str(), UNIT)).await?;
    let id: String = slow.time("Id", within(name, unit.get_property("Id"))).await?;
    let names: Vec<String> = slow.time("Names", within(name, unit.get_property("Names"))).await?;
    let load_state: String = slow
        .time("LoadState", within(name, unit.get_property("LoadState")))
        .await?;
    let active_state: String = slow
        .time("ActiveState", within(name, unit.get_property("ActiveState")))
        .await?;
    let (control_group, control_group_id) = match typed_interface(&id) {
        Some(interface) if load_state != "not-found" => {
            let typed = within(name, proxy(c, path.as_str(), interface)).await?;
            let cg: String = slow
                .time("ControlGroup", within(name, typed.get_property("ControlGroup")))
                .await?;
            let cg_id: u64 = slow
                .time("ControlGroupId", within(name, typed.get_property("ControlGroupId")))
                .await
                .unwrap_or(0);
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

/// Reads one service's `ExecStartPreEx` and `DropInPaths`.
async fn handshake(c: &zbus::Connection, name: &str) -> Result<Handshake, String> {
    let path = load_unit(c, name).await?;
    let unit = within(name, proxy(c, path.as_str(), UNIT)).await?;
    let drop_ins: Vec<String> = within(name, unit.get_property("DropInPaths")).await?;
    let service = within(name, proxy(c, path.as_str(), "org.freedesktop.systemd1.Service")).await?;
    let entries: Vec<ExecEntry> = within(name, service.get_property("ExecStartPreEx")).await?;
    Ok((exec_entries(entries), drop_ins))
}

/// An entry of a service's `ExecStartPreEx` property.
pub(crate) type ExecEntry = (String, Vec<String>, Vec<String>, u64, u64, u64, u64, u32, i32, i32);

fn exec_entries(entries: Vec<ExecEntry>) -> Vec<super::effective::Exec> {
    entries
        .into_iter()
        .map(|(path, argv, flags, ..)| super::effective::Exec { path, argv, flags })
        .collect()
}

/// A service's `ExecStartPreEx` and `DropInPaths` as D-Bus wire bytes
/// (little-endian), through the handshake's classification
/// (`crate::fuzzing`).
pub(crate) fn fuzz_exec(bytes: &[u8]) {
    use zbus::wire::serialized::{Context, Data};
    let data = Data::new(bytes, Context::new(zbus::wire::LE, 0));
    let Ok(((entries, drop_ins), _)) = data.deserialize::<(Vec<ExecEntry>, Vec<String>)>() else {
        return;
    };
    let entries = exec_entries(entries);
    for fail_closed in [false, true] {
        let expected = super::effective::Expected {
            name: "app.service".to_owned(),
            socket: None,
            fail_closed,
        };
        let _ = super::effective::classify(&entries, &drop_ins, "/usr/bin/polywan", &expected);
    }
}

/// What online validation asks the manager (FR-CFG-15, FR-GRP-2): each
/// name's unit, PolyWAN's own unit's control group (or its slice's, when
/// it does not run) and the units `polywan.service` is ordered after,
/// transitively, at most `bound` of them.
pub async fn online_view(
    names: Vec<String>,
    bound: usize,
    view: &std::sync::Mutex<super::online::View>,
) -> Result<(), String> {
    let c = zbus::Connection::system()
        .await
        .map_err(|e| format!("the system bus: {e}"))?;
    let lock = || view.lock().unwrap_or_else(|e| e.into_inner());
    // Whether the manager answers at all (FR-GRP-1: one that does not is a
    // transient failure, which rejects a reload): systemd answers the
    // standard Peer.Ping, whatever later reads of units find.
    within("the system manager", async {
        proxy(&c, "/org/freedesktop/systemd1", "org.freedesktop.DBus.Peer")
            .await?
            .call::<_, _, ()>("Ping", &())
            .await
    })
    .await?;
    lock().replied = true;
    let seen = |u: Unit| super::online::Seen {
        id: u.id,
        names: u.names,
        load_state: u.load_state,
        control_group: u.control_group,
    };
    // Each answer is kept as it comes, so that a bound reached later keeps
    // what was learnt.
    for n in &names {
        let (_, u) = resolve(&c, n).await?;
        lock().units.insert(n.clone(), seen(u));
    }
    for n in &names {
        if lock()
            .units
            .get(n)
            .is_some_and(|u| u.load_state != "not-found" && u.id.ends_with(".service"))
        {
            let h = handshake(&c, n).await?;
            lock().handshakes.insert(n.clone(), h);
        }
    }
    let own = super::online::OWN_UNIT;
    let (path, unit) = resolve(&c, own).await?;
    if !unit.known() {
        return Ok(());
    }
    let own_cgroup = match unit.control_group {
        Some(cg) => Some(cg),
        None => {
            let service = within(own, proxy(&c, &path, "org.freedesktop.systemd1.Service")).await?;
            let slice: String = within(own, service.get_property("Slice")).await?;
            resolve(&c, &slice).await?.1.control_group
        }
    };
    lock().own_cgroup = own_cgroup;
    // The `After=` closure, breadth first.
    let mut queue = std::collections::VecDeque::from([own.to_owned()]);
    let mut visited = BTreeSet::from([own.to_owned()]);
    while let Some(u) = queue.pop_front() {
        let path = load_unit(&c, &u).await?;
        let unit = within(&u, proxy(&c, path.as_str(), UNIT)).await?;
        let after: Vec<String> = within(&u, unit.get_property("After")).await?;
        for a in after {
            if visited.len() >= bound {
                break;
            }
            if visited.insert(a.clone()) {
                lock().after.insert(a.clone());
                queue.push_back(a);
            }
        }
    }
    Ok(())
}

/// `polywan.service`'s sandbox as the manager loaded it: whether its
/// `CapabilityBoundingSet=` keeps `CAP_BPF` and whether its
/// `SystemCallFilter=` allows `bpf` (online check-config's reading when it
/// ran the availability test outside the unit, FR-GRP-1).
pub async fn unit_sandbox() -> Result<(bool, bool), String> {
    const CAP_BPF: u32 = 39;
    let ask = async {
        let c = zbus::Connection::system()
            .await
            .map_err(|e| format!("the system bus: {e}"))?;
        let (path, unit) = resolve(&c, super::online::OWN_UNIT).await?;
        if !unit.known() {
            return Err("polywan.service is not installed".to_owned());
        }
        let service = within("polywan.service", proxy(&c, &path, "org.freedesktop.systemd1.Service")).await?;
        let caps: u64 = within("polywan.service", service.get_property("CapabilityBoundingSet")).await?;
        let (allow, calls): (bool, Vec<String>) =
            within("polywan.service", service.get_property("SystemCallFilter")).await?;
        let listed = calls.iter().any(|c| c == "bpf");
        // An empty deny list filters nothing.
        Ok::<_, String>((caps & (1 << CAP_BPF) != 0, if allow { listed } else { !listed }))
    };
    tokio::time::timeout(Duration::from_secs(5), ask)
        .await
        .map_err(|_| "no answer within 5 s".to_owned())?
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
/// name, installed before `Subscribe()` and the enumeration (C3), and the
/// name's current owner.
async fn streams(c: &zbus::Connection) -> zbus::Result<(Streams, zbus::MessageStream, Option<String>)> {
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
        .sender(BUS)
        .interface(BUS)
        .member("NameOwnerChanged")
        .arg(0, SYSTEMD)
        .build()?;
    let owner = zbus::MessageStream::for_match_rule(rule, c, std::num::NonZeroUsize::new(16)).await?;
    // The manager's unique name, asked once its owner changes are watched:
    // the manager's signals are taken only from it (Mythos L1).
    let current = c
        .call_method(
            Some(BUS),
            "/org/freedesktop/DBus",
            Some(BUS),
            "GetNameOwner",
            &(SYSTEMD,),
        )
        .await
        .ok()
        .and_then(|r| r.body().deserialize::<String>().ok());
    Ok((futures_util::stream::select_all(signals), owner, current))
}

/// The bus's own name: the sender the bus stamps on its signals.
const BUS: &str = "org.freedesktop.DBus";

/// Whether a message was sent by the bus itself. A match rule's sender
/// that is a well-known name is not checked by zbus, and any peer may send
/// a unicast signal with the bus's interface and member: the header's
/// sender, which the bus stamps, is the only proof (Mythos L1).
pub(crate) fn from_bus(m: &zbus::Message) -> bool {
    m.header().sender().is_some_and(|s| s.as_str() == BUS)
}

async fn subscribe(c: &zbus::Connection) -> Result<(), String> {
    let manager = within("the system manager", proxy(c, MANAGER_PATH, MANAGER)).await?;
    match within("Subscribe", manager.call::<_, _, ()>("Subscribe", &())).await {
        // A re-executed manager keeps its subscribers (it serialises them),
        // so subscribing again after a re-execution is answered so.
        Err(e) if e.contains(ALREADY_SUBSCRIBED) => Ok(()),
        r => r,
    }
}

/// systemd's error for a second `Subscribe()` from one client.
const ALREADY_SUBSCRIBED: &str = "org.freedesktop.systemd1.AlreadySubscribed";

/// What the signals dirtied since the connection's task last looked:
/// bounded, a flood collapsing into "every unit".
#[derive(Default)]
struct Dirty {
    all: bool,
    units: BTreeSet<String>,
    objects: BTreeSet<String>,
    /// Manager reloads seen (`Reloading(false)`).
    reloads: u64,
    /// The latest new owner of the manager's name (empty: it left).
    owner: Option<String>,
    /// The connection closed, with why.
    closed: Option<String>,
}

/// At most this many units and objects are kept apart; beyond, every unit
/// is read again.
const DIRTY_BOUND: usize = 1024;

#[derive(Default)]
struct Shared {
    dirty: std::sync::Mutex<Dirty>,
    notify: tokio::sync::Notify,
}

/// Drains the manager's signals and its name's owner changes into
/// [`Dirty`], so that zbus's reader never waits for the connection's task.
/// The manager's signals count only from the unique name that owns its
/// well-known one (`current`, learnt when the owner changes; unknown, every
/// sender counts: a forged one only causes reads). Owner changes count only
/// from the bus itself (Mythos L1).
async fn forward(
    mut signals: Streams,
    mut owner: zbus::MessageStream,
    mut current: Option<String>,
    shared: std::sync::Arc<Shared>,
) {
    loop {
        let closed = tokio::select! {
            m = signals.next() => match m {
                Some(Ok(m)) => {
                    if let Some(o) = &current
                        && m.header().sender().is_none_or(|s| s.as_str() != o)
                    {
                        continue;
                    }
                    let mut d = shared.dirty.lock().unwrap_or_else(|e| e.into_inner());
                    match dirt(&m) {
                        Dirt::Nothing => continue,
                        Dirt::All => {
                            d.all = true;
                            d.reloads += 1;
                        }
                        Dirt::Unit(u) if !d.all => {
                            d.units.insert(u);
                        }
                        Dirt::Object(o) if !d.all => {
                            d.objects.insert(o);
                        }
                        Dirt::Unit(_) | Dirt::Object(_) => {}
                    }
                    if d.units.len() + d.objects.len() > DIRTY_BOUND {
                        d.all = true;
                        d.units.clear();
                        d.objects.clear();
                    }
                    None
                }
                Some(Err(e)) => Some(format!("reading the system manager's signals: {e}")),
                None => Some("the system bus closed the connection".to_owned()),
            },
            m = owner.next() => match m {
                Some(Ok(m)) if !from_bus(&m) => continue,
                Some(Ok(m)) => {
                    let new_owner = m
                        .body()
                        .deserialize::<(String, String, String)>()
                        .map(|(_, _, n)| n)
                        .unwrap_or_default();
                    current = Some(new_owner.clone()).filter(|n| !n.is_empty());
                    shared.dirty.lock().unwrap_or_else(|e| e.into_inner()).owner = Some(new_owner);
                    None
                }
                _ => Some("the system bus closed the connection".to_owned()),
            },
        };
        if let Some(e) = closed {
            shared.dirty.lock().unwrap_or_else(|e| e.into_inner()).closed = Some(e);
            shared.notify.notify_one();
            return;
        }
        shared.notify.notify_one();
    }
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
    let body = m.body();
    match header.member().map(|m| m.as_str()) {
        Some("JobRemoved") => match body.deserialize::<(u32, zbus::ObjectPath<'_>, String, String)>() {
            Ok((_, _, unit, _)) => Dirt::Unit(unit),
            Err(_) => Dirt::All,
        },
        Some("UnitNew" | "UnitRemoved") => match body.deserialize::<(String, zbus::ObjectPath<'_>)>() {
            Ok((unit, _)) => Dirt::Unit(unit),
            Err(_) => Dirt::All,
        },
        Some("Reloading") => match body.deserialize::<bool>() {
            Ok(true) => Dirt::Nothing,
            _ => Dirt::All,
        },
        Some("PropertiesChanged") => match header.path() {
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
        let all = std::mem::take(&mut self.all);
        let names: Vec<String> = if all {
            self.dirty.clear();
            self.names.iter().cloned().collect()
        } else {
            std::mem::take(&mut self.dirty).into_iter().collect()
        };
        let names: Vec<String> = names.into_iter().filter(|n| self.names.contains(n)).collect();
        if names.is_empty() {
            return;
        }
        let (start, mut slow) = (tokio::time::Instant::now(), Slowest::default());
        let count = names.len();
        for name in names {
            let r = resolve_timed(c, &name, &mut slow).await;
            self.record(name, r);
        }
        tracing::debug!(
            "read {count} watched units again ({}) in {} ms, {slow}",
            if all { "all of them" } else { "those the signals named" },
            start.elapsed().as_millis()
        );
    }

    /// A watched name's resolution, read now.
    fn record(&mut self, name: String, r: Result<(String, Unit), String>) {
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

    fn snapshot(&self, reloads: u64) -> Units {
        Units {
            link: Link::Connected,
            units: self.units.clone(),
            reloads,
        }
    }
}

async fn run(mut commands: mpsc::Receiver<Command>, out: watch::Sender<Option<Units>>) {
    let mut watched = Watched::default();
    let mut last: Option<Units> = None;
    let mut failures = 0u32;
    let mut reloads = 0u64;
    macro_rules! publish {
        ($u:expr) => {{
            let u: Units = $u;
            if last.as_ref() != Some(&u) {
                last = Some(u.clone());
                if out.send(Some(u)).is_err() {
                    return;
                }
            }
        }};
    }
    // Commands while not connected: watched names kept, resolutions and
    // reloads refused at once.
    const UNREACHABLE: &str = "the system manager is not reachable";
    let disconnected = |c: Command, watched: &mut Watched| match c {
        Command::Watch(n) => watched.names = n,
        Command::Resync => {}
        Command::Resolve(_, _, tx) => {
            let _ = tx.send(Err(UNREACHABLE.into()));
        }
        Command::Reload(tx) => {
            let _ = tx.send(Err(UNREACHABLE.into()));
        }
        Command::Handshakes(_, tx) => {
            let _ = tx.send(Err(UNREACHABLE.into()));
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
        // The signals are drained by a task of their own from before
        // `Subscribe()`: while this task awaits a call's reply (a reading,
        // `Manager.Reload()`), a reload's flood of signals would otherwise
        // fill the match rules' queues, and zbus's reader, waiting for room,
        // would never deliver the reply. What they dirty is kept bounded.
        let ready = match connection {
            Some(c) => match within("the match rules", streams(&c)).await {
                Ok((signals, owner, current)) => {
                    let shared = std::sync::Arc::new(Shared::default());
                    let drain = tokio::spawn(forward(signals, owner, current, std::sync::Arc::clone(&shared)));
                    match subscribe(&c).await {
                        Ok(()) => Some((c, shared, drain)),
                        Err(e) => {
                            drain.abort();
                            tracing::debug!("{e}");
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("installing the system manager's match rules: {e}");
                    None
                }
            },
            None => None,
        };
        let Some((c, shared, drain)) = ready else {
            publish!(Units {
                link,
                units: BTreeMap::new(),
                reloads,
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
        reloads += 1;
        let mut due = Some(tokio::time::Instant::now());
        let lost = loop {
            let wake = due.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                () = tokio::time::sleep_until(wake), if due.is_some() => {
                    due = None;
                    watched.read(&c).await;
                    publish!(watched.snapshot(reloads));
                }
                () = shared.notify.notified() => {
                    let d = std::mem::take(&mut *shared.dirty.lock().unwrap_or_else(|e| e.into_inner()));
                    if let Some(e) = d.closed {
                        break e;
                    }
                    // The batch's reloads count whatever else it holds
                    // (Codex: an owner loss in the same batch skipped them).
                    reloads += d.reloads;
                    match d.owner {
                        // The manager left the bus: unknown until it is back
                        // (a re-execution takes its name again).
                        Some(o) if o.is_empty() => {
                            watched.units.clear();
                            publish!(Units { link: Link::Unreachable, units: BTreeMap::new(), reloads });
                            due = None;
                            continue;
                        }
                        // FR-GRP-1: a re-execution: subscribe again and
                        // resolve every unit again.
                        Some(_) => {
                            if let Err(e) = subscribe(&c).await {
                                break e;
                            }
                            tracing::info!("the system manager was re-executed: subscribed again");
                            watched.all = true;
                            reloads += 1;
                            due = Some(tokio::time::Instant::now());
                        }
                        None => {}
                    }
                    let mut any = d.all && watched.mark(Dirt::All);
                    for u in d.units {
                        any |= watched.mark(Dirt::Unit(u));
                    }
                    for o in d.objects {
                        any |= watched.mark(Dirt::Object(o));
                    }
                    if any {
                        due.get_or_insert(tokio::time::Instant::now() + SETTLE);
                    }
                }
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
                            publish!(watched.snapshot(reloads));
                        }
                    }
                    Some(Command::Resync) => {
                        watched.all = true;
                        due = Some(tokio::time::Instant::now());
                    }
                    Some(Command::Resolve(name, asked, tx)) => {
                        let queued = asked.elapsed().as_millis();
                        // The handshake stopped waiting (its deadline
                        // passed): a later request would queue behind it.
                        if tx.is_closed() {
                            tracing::debug!("{name}: resolution skipped, its handshake stopped waiting after {queued} ms in the queue");
                            continue;
                        }
                        let (start, mut slow) = (tokio::time::Instant::now(), Slowest::default());
                        let r = resolve_timed(&c, &name, &mut slow).await;
                        tracing::debug!(
                            "{name}: resolved for a handshake after {queued} ms in the queue, calls {} ms, {slow}, {}{}",
                            start.elapsed().as_millis(),
                            if r.is_ok() { "answered" } else { "failed" },
                            if tx.is_closed() { ", the handshake had stopped waiting" } else { "" }
                        );
                        // A watched name's fresh resolution is published
                        // before the answer, so that the groups task never
                        // takes an older snapshot after acting on it.
                        if watched.names.contains(&name) {
                            watched.record(name, r.clone());
                            publish!(watched.snapshot(reloads));
                        }
                        let _ = tx.send(r.map(|(_, u)| u));
                    }
                    Some(Command::Handshakes(names, tx)) => {
                        let mut read = BTreeMap::new();
                        let mut error = None;
                        let (start, mut slow) = (tokio::time::Instant::now(), Slowest::default());
                        let count = names.len();
                        for n in names {
                            // A unit the manager does not know has no
                            // handshake to read (`unknown_service`).
                            match resolve_timed(&c, &n, &mut slow).await {
                                Ok((_, u)) if !u.known() => continue,
                                Ok(_) => {}
                                Err(e) => {
                                    error = Some(e);
                                    break;
                                }
                            }
                            match slow.time("handshake", handshake(&c, &n)).await {
                                Ok(h) => {
                                    read.insert(n, h);
                                }
                                Err(e) => {
                                    error = Some(e);
                                    break;
                                }
                            }
                        }
                        tracing::debug!(
                            "read the handshakes of {count} services in {} ms, {slow}",
                            start.elapsed().as_millis()
                        );
                        let _ = tx.send(error.map_or(Ok(read), Err));
                    }
                    Some(Command::Reload(tx)) => {
                        let r: Result<(), String> = async {
                            let m = proxy(&c, MANAGER_PATH, MANAGER)
                                .await
                                .map_err(|e| format!("the system manager: {e}"))?;
                            // The reply comes once the units were re-read.
                            // FR-GRP-1: every call within 10 s; a reload still
                            // running after it ends by itself and its
                            // `Reloading(false)` reads the handshakes again.
                            within("Manager.Reload()", m.call::<_, _, ()>("Reload", &())).await
                        }
                        .await;
                        let _ = tx.send(r);
                    }
                    None => return,
                },
            }
        };
        drain.abort();
        tracing::warn!("the system manager connection was lost ({lost}); reconnecting");
        publish!(Units {
            link: Link::Unreachable,
            units: BTreeMap::new(),
            reloads,
        });
        failures = 1;
        tokio::time::sleep(backoff(failures)).await;
    }
}

/// A scripted system manager for the groups task's unit tests: the
/// handshakes it reports before and after a `Manager.Reload()` (which runs
/// the generator), what fails, and what was asked.
#[cfg(test)]
#[derive(Default)]
pub struct Script {
    /// What the manager reports until a successful reload.
    pub before: BTreeMap<String, Handshake>,
    /// What it reports after one.
    pub after: BTreeMap<String, Handshake>,
    /// A reload's failure.
    pub reload_error: Option<String>,
    /// A reading's failure.
    pub read_error: Option<String>,
    /// Reloads asked, successful or not.
    pub reloads: u32,
    /// The names of each reading.
    pub reads: Vec<Vec<String>>,
    /// A reload succeeded: `after` is reported.
    pub reloaded: bool,
}

#[cfg(test)]
impl Manager {
    /// A manager answering `handshakes` and `reload` from `script`; the
    /// other calls fail or do nothing.
    pub fn scripted(script: std::sync::Arc<std::sync::Mutex<Script>>) -> Manager {
        let (tx, mut rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(c) = rx.recv().await {
                let mut s = script.lock().unwrap();
                match c {
                    Command::Handshakes(names, tx) => {
                        s.reads.push(names.clone());
                        let r = match &s.read_error {
                            Some(e) => Err(e.clone()),
                            None => {
                                let from = if s.reloaded { &s.after } else { &s.before };
                                Ok(names
                                    .iter()
                                    .filter_map(|n| Some((n.clone(), from.get(n)?.clone())))
                                    .collect())
                            }
                        };
                        let _ = tx.send(r);
                    }
                    Command::Reload(tx) => {
                        s.reloads += 1;
                        let r = match &s.reload_error {
                            Some(e) => Err(e.clone()),
                            None => {
                                s.reloaded = true;
                                Ok(())
                            }
                        };
                        let _ = tx.send(r);
                    }
                    Command::Resolve(_, _, tx) => {
                        let _ = tx.send(Err("scripted".into()));
                    }
                    Command::Watch(_) | Command::Resync => {}
                }
            }
        });
        Manager { tx }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mythos L1: the manager's owner change counts only from the bus
    /// itself; a copy another peer sends (its unique name stamped by the
    /// bus) or a message without a sender does not.
    #[test]
    fn only_the_bus_reports_an_owner_change() {
        let signal = |sender: Option<&str>| {
            let b = zbus::Message::signal("/org/freedesktop/DBus", BUS, "NameOwnerChanged");
            let b = match sender {
                Some(s) => b.sender(s),
                None => b,
            };
            b.build(&(SYSTEMD, ":1.1", "")).unwrap()
        };
        assert!(from_bus(&signal(Some(BUS))));
        assert!(!from_bus(&signal(Some(":1.42"))));
        assert!(!from_bus(&signal(None)));
    }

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
