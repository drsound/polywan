//! The API (SPEC.md §9, FR-API-1 to FR-API-5): HTTP/1.1 and JSON on the
//! control socket and the read-only status socket, served on the I/O
//! runtime (IMPL-4).
//!
//! Each listener admits at most 16 connections, refusing more before any
//! task is created; a connection serves one request (no keep-alive), with
//! heads of at most 8 KiB and 64 fields, and a deadline that covers reading
//! the request, handling it and writing the response (10 s, plus the wait
//! of a long poll). Authorisation is the listener's role and nothing else;
//! every path outside the role's allowlist is 404, every other method on an
//! exposed path 405, without side effects (IMPL-11). Readers use the
//! published status and the event ring only (FR-API-4).

pub mod client;
pub mod socket;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::groups::cgroup::{Peer, Process};

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::doc::answer::ErrorBody;
use crate::doc::{Code, Document, ErrorCode};
use crate::events::{self, Ring};
use crate::status::Status;
use socket::{Access, Published, Record};

/// Connections each listener admits (FR-API-4).
pub const CONNECTIONS: usize = 16;
/// The deadline of an ordinary request (FR-API-4).
pub const DEADLINE: Duration = Duration::from_secs(10);
/// How long a reset's answer may wait for its outcome (FR-API-4): the
/// State answers `busy` at this bound, before the connection's own wait.
pub const RESET_WAIT: Duration = Duration::from_secs(60);
/// The longest wait of an events request (FR-API-2).
pub const MAX_WAIT: Duration = Duration::from_secs(60);
/// Request heads (FR-API-4); hyper's smallest read buffer.
const HEAD_BYTES: usize = 8192;
const HEAD_FIELDS: usize = 64;

/// Why the API could not start: `occupied` when an API socket path holds
/// a foreign or unidentifiable object, which refuses the start (§9, 78);
/// any other bind failure exits with 1, and the unit restarts PolyWAN.
#[derive(Debug)]
pub struct StartError {
    pub message: String,
    pub occupied: bool,
}

/// What a listener exposes (IMPL-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Control,
    Status,
    /// `GET /metrics` on `metrics.listen` (FR-MET-1).
    Metrics,
}

impl Role {
    /// The configuration key of its listener (FR-API-8's `listener_failed`).
    pub fn setting(self) -> &'static str {
        match self {
            Role::Control => "api.socket",
            Role::Status => "api.status_socket",
            Role::Metrics => "metrics.listen",
        }
    }
}

/// A listener that could not be prepared, with the role whose setting
/// names it.
pub type PrepareError = (Role, String);

/// Where a listener listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// A socket of the API (FR-API-1).
    Unix { path: PathBuf, access: Access },
    /// `metrics.listen` (FR-MET-1).
    Tcp(SocketAddr),
}

impl Address {
    /// The same socket path or the same address, whatever the access.
    fn same_place(&self, other: &Address) -> bool {
        match (self, other) {
            (Address::Unix { path: a, .. }, Address::Unix { path: b, .. }) => a == b,
            (Address::Tcp(a), Address::Tcp(b)) => a == b,
            _ => false,
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Address::Unix { path, .. } => write!(f, "{}", path.display()),
            Address::Tcp(addr) => write!(f, "{addr}"),
        }
    }
}

/// One configured listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub role: Role,
    pub address: Address,
}

/// The endpoints of a configuration, with the groups resolved; the metrics
/// listener, if any, comes last.
pub fn endpoints(cfg: &crate::config::Resolved) -> Result<Vec<Endpoint>, String> {
    let api = &cfg.api;
    let gid = |name: &str| -> Result<u32, String> {
        crate::identity::group(name)
            .map_err(|e| format!("api: group {name:?}: {e}"))?
            .ok_or_else(|| format!("api: group {name:?} does not exist"))
    };
    let mut v = vec![Endpoint {
        role: Role::Control,
        address: Address::Unix {
            path: api.socket.clone(),
            access: Access {
                gid: Some(gid(&api.group)?),
            },
        },
    }];
    if let Some(path) = &api.status_socket {
        v.push(Endpoint {
            role: Role::Status,
            address: Address::Unix {
                path: path.clone(),
                access: Access {
                    gid: api.status_group.as_deref().map(gid).transpose()?,
                },
            },
        });
    }
    if let Some(addr) = cfg.metrics_listen {
        v.push(Endpoint {
            role: Role::Metrics,
            address: Address::Tcp(addr),
        });
    }
    Ok(v)
}

/// What the handlers read, and the queue of the State task's commands.
#[derive(Clone)]
pub struct Shared {
    pub status: watch::Receiver<Arc<Status>>,
    pub ring: Arc<Mutex<Ring>>,
    pub latest: watch::Receiver<u64>,
    pub orders: mpsc::Sender<Order>,
    /// Notification tests (FR-MAIL-4), outside the State task.
    pub tester: Arc<crate::notifytest::Tester>,
    /// The notifiers' failures, for the metrics (FR-MET-2).
    pub failures: Arc<crate::metrics::Failures>,
    /// The State task's totals, for the metrics (FR-MET-2).
    pub totals: Arc<std::sync::Mutex<crate::metrics::Totals>>,
    /// The groups task, for the handshakes of registered services
    /// (FR-GRP-2); none in a dry run.
    pub groups: Option<crate::groups::runtime::Handle>,
}

/// A command of the control socket (FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Drain {
        uplink: String,
        force: bool,
    },
    Undrain {
        uplink: String,
    },
    /// `POST /v1/uplinks/{name}/portal-login` (FR-PORTAL-1): the window's
    /// length, checked by the API.
    PortalLogin {
        uplink: String,
        length: Duration,
        /// When the API received it, on `CLOCK_BOOTTIME`: the window's end
        /// counts from it, a suspend included (Codex PK12C-C10, C13).
        at_ms: u64,
    },
    /// `POST /v1/uplinks/{name}/portal-login/end` (FR-PORTAL-2).
    PortalLoginEnd {
        uplink: String,
    },
    /// `POST /v1/forget` (FR-MARK-4).
    Forget {
        kind: crate::config::BindingKind,
        name: String,
    },
    /// `if_digest`: reload only if the bytes captured have this digest
    /// (FR-CFG-9).
    Reload {
        if_digest: Option<String>,
    },
    /// `POST /v1/udp-flows/reset` (FR-UDP-6).
    ResetUdpFlows {
        uplink: Option<String>,
        dry_run: bool,
    },
}

/// The State task's answer to a command: a document of FR-API-5,
/// serialised.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub code: StatusCode,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json<T: Document>(code: StatusCode, document: &T) -> Answer {
        Answer {
            code,
            body: document.to_json(),
        }
    }

    /// A refusal or a failure, with the status of its code (FR-API-3).
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Answer {
        Answer::json(status_of(code), &ErrorBody::new(code, message))
    }
}

/// The HTTP status of an error code (FR-API-3).
pub fn status_of(code: ErrorCode) -> StatusCode {
    use ErrorCode as E;
    match code {
        E::InvalidBody | E::InvalidDuration | E::InvalidQuery => StatusCode::BAD_REQUEST,
        E::NotFound => StatusCode::NOT_FOUND,
        E::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        E::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        E::TestRunning => StatusCode::TOO_MANY_REQUESTS,
        E::NotAdmitted | E::Busy => StatusCode::SERVICE_UNAVAILABLE,
        E::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        E::LastCandidate
        | E::UplinkDrained
        | E::WindowOpen
        | E::KillSwitchExternal
        | E::InUse
        | E::UdpRecoveryOff
        | E::LabelsMissing
        | E::GroupsUnavailable
        | E::GroupConflict
        | E::UnknownLauncher
        | E::NotRegistered
        | E::PeerMismatch
        | E::InvalidScope
        | E::CoveredByUnit
        | E::SystemService
        | E::NotPermitted
        | E::NoUserManager
        | E::ManagerUnreachable
        | E::TargetChanged
        | E::AttachmentFailed => StatusCode::CONFLICT,
    }
}

/// A command and where its answer goes.
pub struct Order {
    pub action: Action,
    pub reply: oneshot::Sender<Answer>,
    /// When the API queued it: its answer's wait starts here, so the State
    /// counts its own wait for the application from here too, whatever the
    /// queue, the validation or the persistence took first.
    pub received: Instant,
}

/// Commands waiting for the State task (FR-API-4: bounded, a full queue is
/// refused).
pub const ORDER_QUEUE: usize = 8;
/// Request bodies (FR-API-4).
const BODY_BYTES: usize = 64 * 1024;

/// Commands of the listener manager, which runs on the I/O runtime.
enum Command {
    /// Stages the sockets of new paths and, for a changed access, a
    /// replacement socket, and binds new metrics addresses (a reload,
    /// FR-API-1, FR-MET-1); nothing changes for clients until the commit.
    /// `id` names the preparation.
    Prepare {
        id: u64,
        endpoints: Vec<Endpoint>,
        reply: oneshot::Sender<Result<(), PrepareError>>,
    },
    /// Publishes preparation `id` and serves it: new and replacement
    /// sockets start, removed and replaced ones close with their
    /// connections; a failed publication puts back what was published.
    Commit {
        id: u64,
        reply: oneshot::Sender<Result<(), CommitError>>,
    },
    /// Discards preparation `id`.
    Rollback { id: u64 },
    /// Closes every listener and removes the published sockets.
    Shutdown(oneshot::Sender<()>),
}

/// Why a commit did not serve the new listeners.
#[derive(Debug)]
pub enum CommitError {
    /// The manager is gone: the API is not served any more.
    Stopped,
    /// No preparation of that id is pending (a defect).
    Stale,
    /// A publication failed; what was published is put back.
    Failed(PrepareError),
}

/// The handle the State task keeps.
#[derive(Clone)]
pub struct Api {
    commands: mpsc::Sender<Command>,
}

impl Api {
    /// Binds the configured sockets and starts serving them. Called at
    /// startup, before the event loop.
    pub async fn start(
        handle: &tokio::runtime::Handle,
        endpoints: Vec<Endpoint>,
        runtime_dir: PathBuf,
        shared: Shared,
    ) -> Result<Api, StartError> {
        let (commands, rx) = mpsc::channel(8);
        let (ready, started) = oneshot::channel();
        handle.spawn(manager(rx, endpoints, Record::new(&runtime_dir), shared, ready));
        started.await.map_err(|_| StartError {
            message: "the API manager stopped".to_owned(),
            occupied: false,
        })??;
        Ok(Api { commands })
    }

    /// Prepares the listeners of a reload (FR-API-1): `id` names the
    /// preparation for its commit or rollback, which may arrive out of
    /// order with a later preparation.
    pub async fn prepare(&self, id: u64, endpoints: Vec<Endpoint>) -> Result<(), PrepareError> {
        let stopped = || (Role::Control, "the API manager stopped".to_owned());
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::Prepare { id, endpoints, reply })
            .await
            .map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }

    /// Publishes and serves preparation `id`, once the manager has done it.
    pub async fn commit(&self, id: u64) -> Result<(), CommitError> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::Commit { id, reply })
            .await
            .map_err(|_| CommitError::Stopped)?;
        rx.await.map_err(|_| CommitError::Stopped)?
    }

    /// Discards preparation `id`.
    pub async fn rollback(&self, id: u64) {
        let _ = self.commands.send(Command::Rollback { id }).await;
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.commands.send(Command::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// A listener bound, not served yet: a socket staged, or a metrics
/// address listening.
enum Bound {
    Unix {
        endpoint: Endpoint,
        staged: socket::Staged,
    },
    Tcp {
        endpoint: Endpoint,
        listener: std::net::TcpListener,
    },
}

impl Bound {
    fn endpoint(&self) -> &Endpoint {
        match self {
            Bound::Unix { endpoint, .. } | Bound::Tcp { endpoint, .. } => endpoint,
        }
    }

    /// The socket file it will publish, which the record lists before the
    /// publication.
    fn published(&self) -> Option<&Published> {
        match self {
            Bound::Unix { staged, .. } => Some(&staged.published),
            Bound::Tcp { .. } => None,
        }
    }

    fn discard(self) {
        if let Bound::Unix { staged, .. } = self {
            socket::discard(staged);
        }
    }
}

/// A listener published, not served yet, with the socket it replaced.
struct Ready {
    endpoint: Endpoint,
    listener: Accepting,
    published: Option<Published>,
    previous: Option<socket::Previous>,
}

/// A serving listener.
struct Listener {
    endpoint: Endpoint,
    published: Option<Published>,
    /// Stops the listener and its connections.
    stop: watch::Sender<bool>,
}

/// The listeners a reload prepared, not served yet.
#[derive(Default)]
struct Prepared {
    id: u64,
    bound: Vec<Bound>,
    endpoints: Vec<Endpoint>,
}

async fn manager(
    mut rx: mpsc::Receiver<Command>,
    initial: Vec<Endpoint>,
    record: Record,
    shared: Shared,
    ready: oneshot::Sender<Result<(), StartError>>,
) {
    let mut serving: Vec<Listener> = Vec::new();
    let mut prepared: Option<Prepared> = None;
    // Replacement sockets left at their paths when putting the old ones
    // back failed: recorded and identified until replaced or removed.
    let mut stranded: Vec<Published> = Vec::new();
    // At startup the record identifies the sockets of an earlier instance.
    let known = record.read();
    let mut started = Ok(());
    let mut bound = Vec::new();
    for e in initial {
        let setting = e.role.setting();
        match bind(e, &known).await {
            Ok(b) => bound.push(b),
            // FR-API-8: the startup log names the code and the setting.
            Err((err, occupied)) => {
                started = Err(StartError {
                    message: format!("{} {setting}: {err}", Code::ListenerFailed.as_str()),
                    occupied,
                });
                break;
            }
        }
    }
    if started.is_err() {
        bound.into_iter().for_each(Bound::discard);
    } else {
        // The earlier instance's sockets stay recorded until replaced.
        match publish(bound, &serving, &record, &known).await {
            Ok(ready) => serving.extend(ready.into_iter().map(|r| serve(r, &shared))),
            Err(((role, err), _)) => {
                started = Err(StartError {
                    message: format!("{} {}: {err}", Code::ListenerFailed.as_str(), role.setting()),
                    occupied: false,
                });
            }
        }
    }
    // A refused start leaves the record as it was: it still identifies
    // the earlier instance's sockets for the next start.
    let failed = started.is_err();
    if !failed {
        let _ = save(&record, &serving, &[]);
    }
    let _ = ready.send(started);
    if failed {
        return;
    }
    while let Some(c) = rx.recv().await {
        match c {
            Command::Prepare { id, endpoints, reply } => {
                // An earlier preparation neither committed nor rolled back
                // is discarded first.
                if let Some(p) = prepared.take() {
                    p.bound.into_iter().for_each(Bound::discard);
                }
                let result = match prepare(&serving, &stranded, &endpoints).await {
                    Ok(bound) => {
                        prepared = Some(Prepared { id, bound, endpoints });
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
            }
            Command::Commit { id, reply } => {
                let Some(p) = prepared.take_if(|p| p.id == id) else {
                    let _ = reply.send(Err(CommitError::Stale));
                    continue;
                };
                let published = match publish(p.bound, &serving, &record, &stranded).await {
                    Ok(published) => published,
                    Err(((role, err), left)) => {
                        stranded.extend(left);
                        let _ = save(&record, &serving, &stranded);
                        let _ = reply.send(Err(CommitError::Failed((role, err))));
                        continue;
                    }
                };
                stranded.retain(|s| {
                    !published
                        .iter()
                        .any(|r| r.published.as_ref().is_some_and(|p| p.path == s.path))
                });
                // Kept: the listeners of an unchanged endpoint. Replaced
                // and removed ones close with their connections (FR-API-1).
                let (kept, gone): (Vec<_>, Vec<_>) = serving.drain(..).partition(|l| p.endpoints.contains(&l.endpoint));
                for l in gone {
                    close(l);
                }
                serving = kept;
                for mut b in published {
                    if let Some(previous) = b.previous.take() {
                        socket::release(previous);
                    }
                    serving.push(serve(b, &shared));
                }
                let _ = save(&record, &serving, &stranded);
                let _ = reply.send(Ok(()));
            }
            Command::Rollback { id } => {
                if let Some(p) = prepared.take_if(|p| p.id == id) {
                    p.bound.into_iter().for_each(Bound::discard);
                }
            }
            Command::Shutdown(done) => {
                if let Some(p) = prepared.take() {
                    p.bound.into_iter().for_each(Bound::discard);
                }
                for l in serving.drain(..) {
                    close(l);
                }
                for s in stranded.drain(..) {
                    socket::unpublish(&s);
                }
                let _ = save(&record, &serving, &[]);
                let _ = done.send(());
                return;
            }
        }
    }
}

/// Writes the record of published sockets: those served and the `others`
/// (about to be published, kept from an earlier instance, or stranded).
fn save(record: &Record, serving: &[Listener], others: &[Published]) -> std::io::Result<()> {
    let list: Vec<Published> = serving
        .iter()
        .filter_map(|l| l.published.clone())
        .chain(others.iter().cloned())
        .collect();
    let written = record.write(&list);
    if let Err(e) = &written {
        warn!("recording the API sockets: {e}");
    }
    written
}

/// Stages or binds what a reload's `endpoints` need beyond what is
/// `serving` (FR-API-1, FR-MET-1): a new path or address, or a replacement
/// socket for a changed access. A failure discards what it bound.
async fn prepare(
    serving: &[Listener],
    stranded: &[Published],
    endpoints: &[Endpoint],
) -> Result<Vec<Bound>, PrepareError> {
    let known: Vec<Published> = serving
        .iter()
        .filter_map(|l| l.published.clone())
        .chain(stranded.iter().cloned())
        .collect();
    let mut bound = Vec::new();
    for e in endpoints {
        let result = match serving.iter().find(|l| l.endpoint.address.same_place(&e.address)) {
            // FR-API-1: an existing path never changes role.
            Some(l) if l.endpoint.role != e.role => Err(format!(
                "{} cannot change from the {:?} to the {:?} socket on reload",
                e.address, l.endpoint.role, e.role
            )),
            Some(l) if l.endpoint == *e => continue,
            // A changed access: a replacement socket with the new one.
            Some(_) => bind(e.clone(), &known).await.map_err(|(err, _)| err),
            // FR-MET-1: a new metrics address too is bound before the
            // commit; a bind failure rejects the reload.
            None => bind(e.clone(), &[]).await.map_err(|(err, _)| err),
        };
        match result {
            Ok(b) => bound.push(b),
            Err(err) => {
                bound.into_iter().for_each(Bound::discard);
                return Err((e.role, err));
            }
        }
    }
    Ok(bound)
}

/// Publishes what was bound (FR-API-1): the record first lists the staged
/// sockets, beside those `serving` and those to `keep` recorded, so that a
/// crash leaves only identified sockets at the paths; then each one by
/// rename, a replaced socket kept aside. A failure puts back what was
/// published and discards the rest; it returns the replacements left at
/// their paths because putting the old socket back failed.
async fn publish(
    bound: Vec<Bound>,
    serving: &[Listener],
    record: &Record,
    keep: &[Published],
) -> Result<Vec<Ready>, (PrepareError, Vec<Published>)> {
    let publishing: Vec<Published> = bound.iter().filter_map(Bound::published).chain(keep).cloned().collect();
    if let Err(e) = save(record, serving, &publishing) {
        let role = bound.first().map_or(Role::Control, |b| b.endpoint().role);
        bound.into_iter().for_each(Bound::discard);
        return Err((
            (role, format!("the record of published sockets cannot be written: {e}")),
            Vec::new(),
        ));
    }
    let mut done: Vec<Ready> = Vec::new();
    let mut rest = bound.into_iter();
    while let Some(b) = rest.next() {
        let result = match b {
            Bound::Tcp { endpoint, listener } => Ok(Ready {
                endpoint,
                listener: Accepting::Tcp(listener),
                published: None,
                previous: None,
            }),
            Bound::Unix { endpoint, staged } => {
                let role = endpoint.role;
                let replaces = serving.iter().any(|l| l.endpoint.address.same_place(&endpoint.address));
                tokio::task::spawn_blocking(move || socket::publish(staged, replaces))
                    .await
                    .map_err(|e| (role, e.to_string()))
                    .and_then(|r| r.map_err(|e| (role, e.to_string())))
                    .map(|(listener, published, previous)| Ready {
                        endpoint,
                        listener: Accepting::Unix(listener),
                        published: Some(published),
                        previous,
                    })
            }
        };
        match result {
            Ok(p) => done.push(p),
            Err(e) => {
                let left = undo(done);
                rest.for_each(Bound::discard);
                return Err((e, left));
            }
        }
    }
    Ok(done)
}

fn close(l: Listener) {
    let _ = l.stop.send(true);
    if let Some(p) = &l.published {
        socket::unpublish(p);
    }
}

/// Undoes publications: replaced sockets go back to their paths, new ones
/// are removed (FR-API-1). Returns the replacements left at their paths
/// because putting the old socket back failed, which the record keeps.
fn undo(done: Vec<Ready>) -> Vec<Published> {
    let mut left = Vec::new();
    for p in done {
        match (p.previous, p.published) {
            (Some(previous), Some(published)) => {
                if !socket::restore(previous, &published) {
                    left.push(published);
                }
            }
            (None, Some(published)) => socket::unpublish(&published),
            _ => {}
        }
    }
    left
}

/// The endpoint staged or bound, or why not, with whether its path is
/// occupied by a foreign or unidentifiable object.
async fn bind(endpoint: Endpoint, known: &[Published]) -> Result<Bound, (String, bool)> {
    let address = endpoint.address.clone();
    let slot = match endpoint.role {
        Role::Status => 's',
        Role::Control | Role::Metrics => 'c',
    };
    let known = known.to_vec();
    tokio::task::spawn_blocking(move || match address {
        Address::Unix { path, access } => socket::stage(&path, access, &known, slot)
            .map(|staged| Bound::Unix { endpoint, staged })
            .map_err(|err| (err.to_string(), err.kind() == std::io::ErrorKind::AlreadyExists)),
        Address::Tcp(addr) => std::net::TcpListener::bind(addr)
            .map(|listener| Bound::Tcp { endpoint, listener })
            .map_err(|e| (format!("metrics.listen {addr}: {e}"), false)),
    })
    .await
    .map_err(|err| (err.to_string(), false))?
}

fn serve(b: Ready, shared: &Shared) -> Listener {
    let Ready {
        endpoint,
        listener,
        published,
        previous: _,
    } = b;
    let (stop, stopped) = watch::channel(false);
    let role = endpoint.role;
    let shared = shared.clone();
    tokio::spawn(async move {
        if let Err(e) = accept_loop(listener, role, shared, stopped).await {
            match role {
                Role::Metrics => warn!("metrics listener stopped: {e}"),
                Role::Control | Role::Status => warn!("API listener stopped: {e}"),
            }
        }
    });
    match &endpoint.address {
        Address::Unix { path, .. } => info!(path = %path.display(), role = ?role, "API socket listening"),
        Address::Tcp(addr) => info!(%addr, "metrics listening"),
    }
    Listener {
        endpoint,
        published,
        stop,
    }
}

/// A listening socket of the API or of the metrics.
enum Accepting {
    Unix(std::os::unix::net::UnixListener),
    Tcp(std::net::TcpListener),
}

/// A connection's stream.
trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

enum Listening {
    Unix(tokio::net::UnixListener),
    Tcp(tokio::net::TcpListener),
}

impl Listening {
    /// A connection, with its peer's credentials on a Unix socket (the PID
    /// and uid of `SO_PEERCRED`, taken when the peer connected).
    async fn accept(&self) -> std::io::Result<(Box<dyn Stream>, Option<(u32, u32)>)> {
        Ok(match self {
            Listening::Unix(l) => {
                let s = l.accept().await?.0;
                let cred = s
                    .peer_cred()
                    .ok()
                    .and_then(|c| Some((c.pid().and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 0)?, c.uid())));
                (Box::new(s), cred)
            }
            Listening::Tcp(l) => (Box::new(l.accept().await?.0), None),
        })
    }
}

/// The peer process of an admitted control-socket connection: its PID with
/// the start time read at once, so that a later process reusing the PID is
/// another one; the handshake, launch and attach identify the caller by it
/// (FR-GRP-2). Read only on the control socket, the only one whose
/// endpoints use it, and only after admission (Mythos L9: a refused or a
/// status connection costs no `/proc` read).
fn peer_of(role: Role, cred: Option<(u32, u32)>) -> Option<Peer> {
    let (pid, uid) = cred.filter(|_| role == Role::Control)?;
    Some(Peer {
        process: Process::read(pid)?,
        uid,
    })
}

async fn accept_loop(
    listener: Accepting,
    role: Role,
    shared: Shared,
    mut stopped: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = match listener {
        Accepting::Unix(l) => {
            l.set_nonblocking(true)?;
            Listening::Unix(tokio::net::UnixListener::from_std(l)?)
        }
        Accepting::Tcp(l) => {
            l.set_nonblocking(true)?;
            Listening::Tcp(tokio::net::TcpListener::from_std(l)?)
        }
    };
    let admitted = Arc::new(Semaphore::new(CONNECTIONS));
    let mut refused = Diagnostics::default();
    loop {
        tokio::select! {
            _ = stopped.changed() => return Ok(()),
            r = listener.accept() => {
                let Ok((stream, cred)) = r else {
                    // A failing accept (descriptors exhausted) is not
                    // retried in a busy loop on the I/O thread (Mythos L9).
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                // FR-API-4: beyond the limit, closed at once; no task, no
                // queue.
                let Ok(permit) = Arc::clone(&admitted).try_acquire_owned() else {
                    refused.note(role);
                    continue;
                };
                let peer = peer_of(role, cred);
                let shared = shared.clone();
                let stopped = stopped.clone();
                tokio::spawn(async move {
                    connection(stream, peer, role, shared, stopped).await;
                    drop(permit);
                });
            }
        }
    }
}

/// Rate-limited diagnostics about clients (FR-API-4).
#[derive(Default)]
struct Diagnostics {
    last: Option<Instant>,
    suppressed: u64,
}

impl Diagnostics {
    fn note(&mut self, role: Role) {
        let now = Instant::now();
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(60))
        {
            self.suppressed += 1;
            return;
        }
        warn!(role = ?role, suppressed = self.suppressed, "API connection limit reached: connection closed");
        self.last = Some(now);
        self.suppressed = 0;
    }
}

async fn connection(
    stream: Box<dyn Stream>,
    peer: Option<Peer>,
    role: Role,
    shared: Shared,
    mut stopped: watch::Receiver<bool>,
) {
    let (deadline_tx, mut deadline) = watch::channel(Instant::now() + DEADLINE);
    let deadline_tx = Arc::new(deadline_tx);
    let service = hyper::service::service_fn(move |req| {
        let shared = shared.clone();
        let deadline = Arc::clone(&deadline_tx);
        async move { Ok::<_, std::convert::Infallible>(handle(req, role, peer, &shared, &deadline).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .keep_alive(false)
        .max_headers(HEAD_FIELDS)
        .max_buf_size(HEAD_BYTES)
        .timer(TokioTimer::new())
        .header_read_timeout(DEADLINE);
    let conn = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(conn);
    loop {
        let until = *deadline.borrow();
        tokio::select! {
            _ = &mut conn => return,
            _ = tokio::time::sleep_until(until) => return,
            r = deadline.changed() => if r.is_err() { return },
            _ = stopped.changed() => return,
        }
    }
}

type Reply = Response<Full<Bytes>>;

fn reply(code: StatusCode, body: impl Into<Bytes>) -> Reply {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = code;
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}

fn send(a: Answer) -> Reply {
    reply(a.code, a.body)
}

fn error(code: ErrorCode, message: &str) -> Reply {
    send(Answer::error(code, message))
}

fn document<T: Document>(code: StatusCode, document: &T) -> Reply {
    send(Answer::json(code, document))
}

/// A command on an uplink (FR-API-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Drain,
    Undrain,
    PortalLogin,
    PortalLoginEnd,
}

/// The endpoints of the API and of the metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Route {
    Status,
    Events,
    Metrics,
    Reload,
    NotifyTest,
    Forget,
    UdpFlowsReset,
    Launch,
    Attach,
    Uplink { name: String, op: Op },
}

impl Route {
    fn parse(path: &str) -> Option<Route> {
        Some(match path {
            "/v1/status" => Route::Status,
            "/v1/events" => Route::Events,
            "/metrics" => Route::Metrics,
            "/v1/reload" => Route::Reload,
            "/v1/notify-test" => Route::NotifyTest,
            "/v1/forget" => Route::Forget,
            "/v1/udp-flows/reset" => Route::UdpFlowsReset,
            "/v1/launch" => Route::Launch,
            "/v1/attach" => Route::Attach,
            _ => {
                let (name, op) = path.strip_prefix("/v1/uplinks/")?.split_once('/')?;
                let op = match op {
                    "drain" => Op::Drain,
                    "undrain" => Op::Undrain,
                    "portal-login" => Op::PortalLogin,
                    "portal-login/end" => Op::PortalLoginEnd,
                    _ => return None,
                };
                if name.is_empty() {
                    return None;
                }
                Route::Uplink {
                    name: name.to_owned(),
                    op,
                }
            }
        })
    }

    /// The listeners that expose the route, and its method (IMPL-11,
    /// FR-API-3, FR-MET-1).
    fn rule(&self) -> (&'static [Role], Method) {
        match self {
            Route::Status | Route::Events => (&[Role::Control, Role::Status], Method::GET),
            Route::Metrics => (&[Role::Metrics], Method::GET),
            Route::Reload
            | Route::NotifyTest
            | Route::Forget
            | Route::UdpFlowsReset
            | Route::Launch
            | Route::Attach
            | Route::Uplink { .. } => (&[Role::Control], Method::POST),
        }
    }
}

async fn handle(
    req: Request<Incoming>,
    role: Role,
    peer: Option<Peer>,
    shared: &Shared,
    deadline: &watch::Sender<Instant>,
) -> Reply {
    let Some(route) = Route::parse(req.uri().path()) else {
        return error(ErrorCode::NotFound, "not found");
    };
    let (roles, method) = route.rule();
    if !roles.contains(&role) {
        return error(ErrorCode::NotFound, "not found");
    }
    if req.method() != method {
        return error(ErrorCode::MethodNotAllowed, "method not allowed");
    }
    let query = req.uri().query().unwrap_or("").to_owned();
    // The handshake's budget counts from the request's arrival (FR-API-4).
    let received = Instant::now();
    // A write endpoint's body is read within its bound.
    let body = if method == Method::POST {
        match read_body(req, &route).await {
            Ok(body) => body,
            Err((code, e)) => return error(code, &e),
        }
    } else {
        Body::default()
    };
    match route {
        Route::Status => status(shared),
        Route::Events => events(&query, shared, deadline).await,
        Route::Metrics => metrics(shared),
        Route::NotifyTest => notify_test(shared, deadline).await,
        Route::Reload => {
            let if_digest = body.if_digest;
            command(Action::Reload { if_digest }, shared).await
        }
        Route::Forget => match body.forget {
            Some((kind, name)) => command(Action::Forget { kind, name }, shared).await,
            None => error(
                ErrorCode::InvalidBody,
                "body: {\"kind\": KIND, \"name\": NAME} is required",
            ),
        },
        Route::Attach => match body.attach {
            Some(AttachBody::Unit { unit, fail_closed }) => send(
                crate::groups::handshake::answer(
                    shared.groups.as_ref(),
                    unit,
                    fail_closed,
                    peer.map(|p| p.process),
                    received,
                )
                .await
                .answer(),
            ),
            Some(AttachBody::Launcher { launcher, pid }) => send(
                crate::groups::request::answer(shared.groups.as_ref(), launcher, Some(pid), peer, received)
                    .await
                    .answer(),
            ),
            None => error(
                ErrorCode::InvalidBody,
                "body: {\"unit\": NAME, \"fail_closed\": BOOL} or {\"launcher\": NAME, \"pid\": PID} is required",
            ),
        },
        Route::Launch => match body.launch {
            Some(launcher) => send(
                crate::groups::request::answer(shared.groups.as_ref(), launcher, None, peer, received)
                    .await
                    .answer(),
            ),
            None => error(ErrorCode::InvalidBody, "body: {\"launcher\": NAME} is required"),
        },
        Route::UdpFlowsReset => {
            // FR-API-4: a reset may wait for its outcome beyond the deadline.
            let _ = deadline.send(Instant::now() + RESET_WAIT + DEADLINE);
            let (uplink, dry_run) = body.reset;
            // The State answers at RESET_WAIT; the margin is its.
            let wait = RESET_WAIT + Duration::from_secs(5);
            command_within(Action::ResetUdpFlows { uplink, dry_run }, shared, wait).await
        }
        Route::Uplink { name: uplink, op } => {
            let action = match op {
                Op::Drain => Action::Drain {
                    uplink,
                    force: body.force,
                },
                Op::Undrain => Action::Undrain { uplink },
                Op::PortalLogin => match crate::portal::length(body.length.as_deref()) {
                    Ok(length) => Action::PortalLogin {
                        uplink,
                        length,
                        at_ms: crate::state::boottime_ms().unwrap_or(0),
                    },
                    Err(e) => return error(ErrorCode::InvalidDuration, &e),
                },
                Op::PortalLoginEnd => Action::PortalLoginEnd { uplink },
            };
            command(action, shared).await
        }
    }
}

/// The parsing [`handle`] does of a request's path, query and body, without
/// a connection (`crate::fuzzing`): every role, so that every route is
/// reached.
pub(crate) fn fuzz_request(path: &str, query: &str, body: &[u8]) {
    let Some(route) = Route::parse(path) else { return };
    if route.rule().1 == Method::POST {
        if let Ok(Body { length, .. }) = parse_body(&route, body)
            && let Route::Uplink {
                op: Op::PortalLogin, ..
            } = route
        {
            let _ = crate::portal::length(length.as_deref());
        }
    } else if route == Route::Events {
        let _ = parse_events_query(query);
    }
}

/// The body of a write endpoint, within its bound.
async fn read_body(req: Request<Incoming>, route: &Route) -> Result<Body, (ErrorCode, String)> {
    use http_body_util::{BodyExt, Limited};

    let body = match Limited::new(req.into_body(), BODY_BYTES).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return Err((ErrorCode::TooLarge, "request body too large".to_owned())),
    };
    parse_body(route, &body).map_err(|e| (ErrorCode::InvalidBody, e))
}

/// A command goes to the State task, the answer comes back before the
/// deadline.
async fn command(action: Action, shared: &Shared) -> Reply {
    command_within(action, shared, DEADLINE - Duration::from_secs(1)).await
}

/// [`command`] waiting `wait` for the answer.
async fn command_within(action: Action, shared: &Shared, wait: Duration) -> Reply {
    let (tx, answer) = oneshot::channel();
    let order = Order {
        action,
        reply: tx,
        received: Instant::now(),
    };
    match shared.orders.try_send(order) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            return error(ErrorCode::Busy, "too many commands in progress; not taken");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            return error(ErrorCode::Busy, "the daemon is stopping; not taken");
        }
    }
    // The State task answers within the deadline; the margin leaves time
    // for the response write.
    match tokio::time::timeout(wait, answer).await {
        Ok(Ok(a)) => send(a),
        Ok(Err(_)) => error(
            ErrorCode::Busy,
            "the daemon is stopping; whether the command was taken is unknown",
        ),
        Err(_) => error(
            ErrorCode::Busy,
            "no answer in time; whether the command was taken is unknown, it may still complete",
        ),
    }
}

/// `POST /v1/notify-test` (FR-MAIL-4): one test at a time (429), refused
/// before any channel starts when the email notifier cannot take it (503);
/// its budget extends the deadline, the response write keeps its own. A
/// disconnected client cancels nothing: the test runs to its end once.
async fn notify_test(shared: &Shared, deadline: &watch::Sender<Instant>) -> Reply {
    use crate::notifytest::Refusal;

    let tester = Arc::clone(&shared.tester);
    let Ok(running) = tester.begin() else {
        return error(ErrorCode::TestRunning, "a notification test is running");
    };
    let _ = deadline.send(Instant::now() + tester.budget() + DEADLINE);
    let task = tokio::spawn(async move {
        let r = tester.run().await;
        drop(running);
        r
    });
    let r = task.await;
    let _ = deadline.send(Instant::now() + DEADLINE);
    match r {
        Ok(Ok(channels)) => document(StatusCode::OK, &crate::notifytest::Answer { channels }),
        Ok(Err(Refusal::Busy)) => error(ErrorCode::TestRunning, "a notification test is running"),
        Ok(Err(Refusal::Unavailable)) => error(ErrorCode::NotAdmitted, "the email notifier cannot take a test now"),
        Err(_) => error(ErrorCode::Internal, "the test did not complete"),
    }
}

/// What a write endpoint's body says: `{"force": bool}` for a drain,
/// `{"if_digest": "HEX"}` for a reload (FR-CFG-9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Body {
    force: bool,
    if_digest: Option<String>,
    forget: Option<(crate::config::BindingKind, String)>,
    /// A reset's uplink and `dry_run` (FR-UDP-6).
    reset: (Option<String>, bool),
    /// A portal-login window's length as written, checked by the handler
    /// (FR-PORTAL-1, `invalid_duration`).
    length: Option<String>,
    /// `POST /v1/attach`'s form (FR-API-3).
    attach: Option<AttachBody>,
    /// `POST /v1/launch`'s launcher group (FR-GRP-3).
    launch: Option<String>,
}

/// The two forms of `POST /v1/attach` (FR-API-3); a body mixing both is
/// refused.
#[derive(Clone, Debug, PartialEq, Eq)]
enum AttachBody {
    /// A registered service's handshake (FR-GRP-2).
    Unit { unit: String, fail_closed: bool },
    /// A running process's control group into a launcher group (FR-GRP-3).
    Launcher { launcher: String, pid: u32 },
}

impl AttachBody {
    fn parse(body: &[u8]) -> Result<AttachBody, String> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Unit {
            unit: String,
            #[serde(default)]
            fail_closed: bool,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Launcher {
            launcher: String,
            pid: u32,
        }
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Either {
            Unit(Unit),
            Launcher(Launcher),
        }
        match serde_json::from_slice(body) {
            Ok(Either::Unit(u)) => Ok(AttachBody::Unit {
                unit: u.unit,
                fail_closed: u.fail_closed,
            }),
            Ok(Either::Launcher(l)) => Ok(AttachBody::Launcher {
                launcher: l.launcher,
                pid: l.pid,
            }),
            Err(_) => Err(
                "body: {\"unit\": NAME, \"fail_closed\": BOOL} or {\"launcher\": NAME, \"pid\": PID}, not both"
                    .to_owned(),
            ),
        }
    }
}

/// The body of a write endpoint: only a drain, a portal-login window, a
/// reload, a forget and a reset take one; whitespace is no body.
fn parse_body(route: &Route, body: &[u8]) -> Result<Body, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PortalBody {
        #[serde(rename = "for")]
        length: Option<String>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DrainBody {
        #[serde(default)]
        force: bool,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReloadBody {
        if_digest: Option<String>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ForgetBody {
        kind: crate::config::BindingKind,
        name: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LaunchBody {
        launcher: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ResetBody {
        uplink: Option<String>,
        #[serde(default)]
        dry_run: bool,
    }
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Body::default());
    }
    match route {
        Route::Uplink {
            op: Op::PortalLogin, ..
        } => {
            let b: PortalBody = serde_json::from_slice(body).map_err(|e| format!("body: {e}"))?;
            Ok(Body {
                length: b.length,
                ..Body::default()
            })
        }
        Route::Uplink { op: Op::Drain, .. } => {
            let b: DrainBody = serde_json::from_slice(body).map_err(|e| format!("body: {e}"))?;
            Ok(Body {
                force: b.force,
                ..Body::default()
            })
        }
        Route::Reload => {
            let b: ReloadBody = serde_json::from_slice(body).map_err(|e| format!("body: {e}"))?;
            if let Some(d) = &b.if_digest
                && !(d.len() == 64 && d.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                return Err("if_digest: not a SHA-256 digest (64 hexadecimal digits)".to_owned());
            }
            Ok(Body {
                if_digest: b.if_digest.map(|d| d.to_ascii_lowercase()),
                ..Body::default()
            })
        }
        Route::Forget => {
            let b: ForgetBody = serde_json::from_slice(body).map_err(|e| format!("body: {e}"))?;
            if b.name.is_empty() || b.name.len() > 256 {
                return Err("name: from 1 to 256 bytes".to_owned());
            }
            Ok(Body {
                forget: Some((b.kind, b.name)),
                ..Body::default()
            })
        }
        Route::Attach => {
            let b = AttachBody::parse(body)?;
            let name = match &b {
                AttachBody::Unit { unit, .. } => unit,
                AttachBody::Launcher { launcher, .. } => launcher,
            };
            if name.is_empty() || name.len() > 256 {
                return Err("name: from 1 to 256 bytes".to_owned());
            }
            Ok(Body {
                attach: Some(b),
                ..Body::default()
            })
        }
        Route::Launch => {
            let b: LaunchBody = serde_json::from_slice(body).map_err(|e| format!("body: {e}"))?;
            if b.launcher.is_empty() || b.launcher.len() > 256 {
                return Err("launcher: from 1 to 256 bytes".to_owned());
            }
            Ok(Body {
                launch: Some(b.launcher),
                ..Body::default()
            })
        }
        Route::UdpFlowsReset => {
            let b: ResetBody = serde_json::from_slice(body).map_err(|e| format!("body: {e}"))?;
            if let Some(u) = &b.uplink
                && !crate::config::valid_uplink_name(u)
            {
                return Err("uplink: not an uplink name".to_owned());
            }
            Ok(Body {
                reset: (b.uplink, b.dry_run),
                ..Body::default()
            })
        }
        _ => Err("this endpoint takes no body".to_owned()),
    }
}

/// `GET /metrics` (FR-MET-2), in the Prometheus text format.
fn metrics(shared: &Shared) -> Reply {
    let s = Arc::clone(&shared.status.borrow());
    let mut r = reply(
        StatusCode::OK,
        crate::metrics::render(&s, &shared.totals, &shared.failures),
    );
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    r
}

/// The status document (FR-API-6): the published snapshot, whose uptime
/// is computed as it is serialised.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "StatusDocument"))]
#[serde(transparent)]
pub struct StatusReply(Arc<Status>);

impl StatusReply {
    pub fn new(status: Arc<Status>) -> StatusReply {
        StatusReply(status)
    }
}

fn status(shared: &Shared) -> Reply {
    let reply = StatusReply::new(Arc::clone(&shared.status.borrow()));
    document(StatusCode::OK, &reply)
}

/// Query parameters of `GET /v1/events`.
#[derive(Debug, Default, PartialEq)]
struct EventsQuery {
    instance: Option<String>,
    after: Option<u64>,
    limit: usize,
    wait: Duration,
}

fn parse_events_query(query: &str) -> Result<EventsQuery, String> {
    let mut q = EventsQuery {
        limit: events::RING_EVENTS,
        ..EventsQuery::default()
    };
    let fields: BTreeMap<&str, &str> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    for (k, v) in fields {
        let number = || v.parse::<u64>().map_err(|_| format!("{k}: not a number"));
        match k {
            "instance" if v.bytes().all(|b| b.is_ascii_hexdigit()) && v.len() <= 64 => q.instance = Some(v.to_owned()),
            "instance" => return Err("instance: not an instance identifier".into()),
            "after" => q.after = Some(number()?),
            "limit" => q.limit = (number()? as usize).clamp(1, events::RING_EVENTS),
            "wait" => q.wait = Duration::from_secs(number()?).min(MAX_WAIT),
            _ => return Err(format!("unknown parameter {k:?}")),
        }
    }
    Ok(q)
}

async fn events(query: &str, shared: &Shared, deadline: &watch::Sender<Instant>) -> Reply {
    let q = match parse_events_query(query) {
        Ok(q) => q,
        Err(e) => return error(ErrorCode::InvalidQuery, &e),
    };
    let page = |q: &EventsQuery| {
        shared.ring.lock().unwrap_or_else(|e| e.into_inner()).page(
            q.instance.as_deref(),
            q.after,
            q.limit,
            events::RING_BYTES - events::PAGE_ENVELOPE,
        )
    };
    let mut p = page(&q);
    if p.events.is_empty() && !p.reset && !q.wait.is_zero() {
        // FR-API-4: the wait extends the deadline, never the routing state.
        let _ = deadline.send(Instant::now() + q.wait + DEADLINE);
        let after = q.after.unwrap_or(0);
        let mut latest = shared.latest.clone();
        let _ = tokio::time::timeout(q.wait, latest.wait_for(|s| *s > after)).await;
        p = page(&q);
    }
    document(StatusCode::OK, &p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_are_recognised() {
        let control = |path: &str| Route::parse(path).is_some_and(|r| r.rule().0 == [Role::Control]);
        assert!(control("/v1/reload"));
        assert!(control("/v1/notify-test"));
        assert!(control("/v1/attach"));
        assert!(control("/v1/launch"));
        assert!(control("/v1/uplinks/a/drain"));
        assert!(control("/v1/forget"));
        assert!(control("/v1/udp-flows/reset"));
        assert!(
            !control("/v1/uplinks/fiber/forget"),
            "FR-API-3: forget takes its kind in the body"
        );
        assert!(!control("/v1/uplinks//drain"));
        assert!(!control("/v1/uplinks/a/delete"));
        assert!(!control("/v1/uplinks/a/b/drain"));
        assert!(!control("/v1/status"));
        assert_eq!(
            Route::parse("/v1/uplinks/fiber/undrain"),
            Some(Route::Uplink {
                name: "fiber".into(),
                op: Op::Undrain
            })
        );
        assert_eq!(
            Route::parse("/v1/status").unwrap().rule(),
            (&[Role::Control, Role::Status][..], Method::GET)
        );
        assert_eq!(
            Route::parse("/metrics").unwrap().rule(),
            (&[Role::Metrics][..], Method::GET)
        );
        assert_eq!(Route::parse("/v1/nothing"), None);
        // FR-API-3: the portal-login window's two endpoints.
        assert!(control("/v1/uplinks/wifi/portal-login"));
        assert_eq!(
            Route::parse("/v1/uplinks/wifi/portal-login/end"),
            Some(Route::Uplink {
                name: "wifi".into(),
                op: Op::PortalLoginEnd
            })
        );
        assert!(!control("/v1/uplinks/wifi/portal-login/start"));
    }

    /// FR-API-3, AS-84: a window's body, `{"for": DURATION}` optional
    /// (its range is `portal::length`'s, `invalid_duration` in the handler);
    /// anything else `invalid_body`.
    #[test]
    fn attach_bodies_take_one_form() {
        let unit = |b: &str| parse_body(&Route::Attach, b.as_bytes()).map(|b| b.attach);
        assert_eq!(
            unit(r#"{"unit": "a.service", "fail_closed": true}"#),
            Ok(Some(AttachBody::Unit {
                unit: "a.service".into(),
                fail_closed: true
            }))
        );
        assert_eq!(
            unit(r#"{"unit": "a.service"}"#),
            Ok(Some(AttachBody::Unit {
                unit: "a.service".into(),
                fail_closed: false
            }))
        );
        assert_eq!(
            unit(r#"{"launcher": "web", "pid": 7}"#),
            Ok(Some(AttachBody::Launcher {
                launcher: "web".into(),
                pid: 7
            }))
        );
        // FR-API-3: a body mixing both forms is refused.
        assert!(unit(r#"{"unit": "a.service", "launcher": "web", "pid": 7}"#).is_err());
        assert!(unit(r#"{"unit": ""}"#).is_err());
        assert!(unit(r#"{"unit": "a.service", "other": 1}"#).is_err());
    }

    #[test]
    fn fr_grp_3_launch_bodies_name_one_launcher_group() {
        let launch = |b: &str| parse_body(&Route::Launch, b.as_bytes()).map(|b| b.launch);
        assert_eq!(launch(r#"{"launcher": "web"}"#), Ok(Some("web".into())));
        assert!(launch(r#"{"launcher": ""}"#).is_err());
        assert!(launch(r#"{"launcher": "web", "pid": 7}"#).is_err());
        assert_eq!(launch(""), Ok(None), "no body: refused by the handler");
    }

    #[test]
    fn portal_login_bodies_are_parsed() {
        let portal = Route::Uplink {
            name: "wifi".into(),
            op: Op::PortalLogin,
        };
        let length = |b: &[u8]| parse_body(&portal, b).map(|b| b.length);
        assert_eq!(length(b""), Ok(None));
        assert_eq!(length(br#"{"for": "90s"}"#), Ok(Some("90s".to_owned())));
        assert_eq!(length(br#"{}"#), Ok(None));
        for bad in [&br#"{"for": 60}"#[..], br#"{"until": "5m"}"#, b"x"] {
            assert!(length(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn bodies_are_parsed() {
        let drain = Route::Uplink {
            name: "a".into(),
            op: Op::Drain,
        };
        assert!(parse_body(&drain, br#"{"force": true}"#).unwrap().force);
        assert_eq!(parse_body(&drain, b""), Ok(Body::default()));
        assert!(parse_body(&drain, br#"{"force": 1}"#).is_err());
        assert!(parse_body(&drain, br#"{"other": true}"#).is_err());
        assert!(parse_body(&Route::Reload, b"x").is_err());
        // FR-UDP-6: the uplink is optional, the dry run off by default.
        let reset = |b: &[u8]| parse_body(&Route::UdpFlowsReset, b).map(|b| b.reset);
        assert_eq!(reset(b""), Ok((None, false)));
        assert_eq!(
            reset(br#"{"uplink": "fiber", "dry_run": true}"#),
            Ok((Some("fiber".into()), true))
        );
        assert_eq!(reset(br#"{"dry_run": false}"#), Ok((None, false)));
        for bad in [&br#"{"uplink": "a b"}"#[..], br#"{"dry": true}"#, br#"{"uplink": 3}"#] {
            assert!(reset(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parse_body(&Route::Reload, b" \n"), Ok(Body::default()));
        // FR-CFG-9: a conditional reload names a SHA-256 digest.
        let hex = "AB".repeat(32);
        let b = parse_body(&Route::Reload, format!(r#"{{"if_digest": "{hex}"}}"#).as_bytes()).unwrap();
        assert_eq!(b.if_digest, Some("ab".repeat(32)));
        assert!(parse_body(&Route::Reload, br#"{"if_digest": "abc"}"#).is_err());
        assert!(parse_body(&Route::Reload, br#"{"force": true}"#).is_err());
        let forget = parse_body(&Route::Forget, br#"{"kind": "selection", "name": "uplink:a"}"#).unwrap();
        assert_eq!(
            forget.forget,
            Some((crate::config::BindingKind::Selection, "uplink:a".to_owned()))
        );
        for bad in [
            &br#"{"kind": "path", "name": "a"}"#[..],
            br#"{"kind": "uplink"}"#,
            br#"{"kind": "uplink", "name": ""}"#,
            br#"{"kind": "uplink", "name": "a", "force": true}"#,
        ] {
            assert!(
                parse_body(&Route::Forget, bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(
            parse_body(&Route::Forget, b"").unwrap().forget,
            None,
            "refused by the handler"
        );
        assert!(parse_body(&Route::NotifyTest, br#"{"force": true}"#).is_err());
    }

    #[test]
    fn events_queries_are_parsed_and_bounded() {
        let q = parse_events_query("instance=ab12&after=7&limit=5000&wait=600").unwrap();
        assert_eq!(
            q,
            EventsQuery {
                instance: Some("ab12".into()),
                after: Some(7),
                limit: 1000,
                wait: MAX_WAIT
            }
        );
        assert_eq!(parse_events_query("").unwrap().limit, 1000);
        assert!(parse_events_query("after=x").is_err());
        assert!(parse_events_query("instance=zz").is_err());
        assert!(parse_events_query("verbose=1").is_err());
    }
}
