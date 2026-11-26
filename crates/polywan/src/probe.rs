//! Prober (SPEC.md §5.2, spike S5): one task per ready path, running the
//! rounds the State commands one at a time (FR-PROBE-4, design note 12 D5:
//! the schedule is the State's, [`crate::schedule`]), ICMP echo over a raw
//! socket and TCP handshakes, every socket bound to the path's source and
//! interface and marked with the path's probe value before its first packet
//! (FR-PROBE-1).
//!
//! Every report carries the path generation the task was started with and
//! the round's number; the State task discards reports of older generations
//! (FR-PROBE-3). A task is aborted as soon as its path stops being ready or
//! its interface index, source or configuration changes, which cancels its
//! open attempts; a rename of the same device only changes the name later
//! sockets bind to (PK12-D19).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use socket2::{Domain, Protocol, SockAddr, SockFilter, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout_at};
use tracing::debug;

use crate::config::Target;
use crate::model::PathKey;

const TOKEN_LEN: usize = 16;
const EINPROGRESS: i32 = 115;

/// ICMP echo reply types.
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REPLY_V6: u8 = 129;

/// Packets read from a raw socket before the other tasks of the routing
/// executor run: a flood must not monopolise it.
pub(crate) const BATCH: usize = 64;

/// Classic BPF opcodes (linux/filter.h).
const LDB_ABS: u16 = 0x30; // BPF_LD | BPF_B | BPF_ABS
const LDB_IND: u16 = 0x50; // BPF_LD | BPF_B | BPF_IND
const LDX_MSH: u16 = 0xb1; // BPF_LDX | BPF_B | BPF_MSH: X = 4 * (P[k] & 0xf)
const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const RET_K: u16 = 0x06; // BPF_RET | BPF_K

/// A socket filter for a raw ICMP socket that passes only messages of
/// `icmp_type` with code 0, so that the kernel drops every other message
/// before it is queued. An IPv4 raw socket sees the IP header first; an
/// IPv6 one starts at the ICMPv6 header.
pub(crate) fn icmp_filter(ipv4: bool, icmp_type: u8) -> Vec<SockFilter> {
    // Load the byte at offset k of the ICMP header into A.
    let load = |k| {
        if ipv4 {
            SockFilter::new(LDB_IND, 0, 0, k)
        } else {
            SockFilter::new(LDB_ABS, 0, 0, k)
        }
    };
    let mut v = Vec::new();
    if ipv4 {
        // X = the IP header's length.
        v.push(SockFilter::new(LDX_MSH, 0, 0, 0));
    }
    v.extend([
        load(0),
        SockFilter::new(JEQ_K, 0, 3, u32::from(icmp_type)),
        load(1),
        SockFilter::new(JEQ_K, 0, 1, 0),
        SockFilter::new(RET_K, 0, 0, u32::MAX),
        SockFilter::new(RET_K, 0, 0, 0),
    ]);
    v
}

/// What a prober task needs; any change but the interface's name means a
/// new generation.
#[derive(Clone, Debug, PartialEq)]
pub struct Spec {
    pub path: PathKey,
    pub generation: u64,
    /// The device's current name, which a rename changes without a new
    /// generation ([`Prober::rename`]).
    pub interface: String,
    /// The interface's index when the prober starts: an interface recreated
    /// under the same name is a new generation (FR-PROBE-3), since sockets
    /// bound to the old one never see the new one.
    pub ifindex: u32,
    pub source: IpAddr,
    /// Encoded probe value of the uplink (FR-MARK-2, FR-MARK-3).
    pub mark: u32,
    pub targets: Vec<Target>,
    pub timeout: Duration,
    pub attempts: u8,
    pub required_reachable: u8,
    /// With quality gates every started attempt runs to its end (FR-PROBE-4).
    pub run_to_completion: bool,
}

/// One completed attempt (FR-PROBE-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub target: Target,
    pub rtt: Option<Duration>,
}

#[derive(Clone, Debug)]
pub struct RoundReport {
    pub path: PathKey,
    pub generation: u64,
    /// The round's number, as the State commanded it.
    pub round: u64,
    /// When the round actually started (FR-PROBE-4's rates count from it).
    pub started: std::time::Instant,
    /// The whole round was cancelled by [`Command::Cancel`]: no outcome, its
    /// attempts counted in `canceled` (FR-PROBE-3).
    pub cancelled: bool,
    /// When the round ended, as the prober saw it: a report queued across
    /// a suspend keeps its time (FR-API-6's last completed round).
    pub ended: std::time::SystemTime,
    /// The suspend offset at the round's start and end
    /// ([`crate::clock`]): a round that ran across a suspend is cancelled
    /// on receipt (PK12-D9).
    pub offsets: (i64, i64),
    pub passed: bool,
    pub reachable: usize,
    pub samples: Vec<Sample>,
    /// Attempts stopped by the early end of the round.
    pub canceled: usize,
}

/// A prober that could not start (for example a socket error); the State
/// task logs it and retries with the next generation or reconciliation.
#[derive(Debug)]
pub struct StartError {
    pub path: PathKey,
    pub generation: u64,
    pub error: io::Error,
}

/// What the State asks of a prober, and the heartbeat's tokens (IMPL-12).
#[derive(Debug)]
pub enum Command {
    /// Run this round now; rounds never overlap, the State sends the next
    /// one only after the report of the previous one. `offset` is the
    /// suspend offset the State's last check read without seeing a resume:
    /// the round's start offset is the lower of it and the prober's own
    /// reading, so that a round commanded before a suspend and started
    /// after it is still seen as across it (Fable PK12B-F2, Codex
    /// PK12B-C8).
    Start { round: u64, offset: i64 },
    /// Cancel this round if it is running (a resume, FR-PROBE-4).
    Cancel(u64),
    /// A heartbeat token: acknowledged while the prober waits for its next
    /// round or for an attempt's deadline, both legitimate waits.
    Token(crate::heartbeat::Token),
}

/// Commands waiting for the prober: a start and a cancellation at most.
const COMMANDS: usize = 8;

/// A diagnostic batch's result (FR-PROBE-6): never a round's outcome.
#[derive(Clone, Debug)]
pub struct BatchReport {
    pub path: PathKey,
    /// The batch's number, unique in the daemon, as the State commanded it.
    pub batch: u64,
    /// The `icmp` targets that completed a TCP handshake on port 443.
    pub reached: usize,
    /// At least `required_reachable` of them.
    pub succeeded: bool,
}

/// The port of the diagnostic batch's connections (FR-PROBE-6).
pub const BATCH_PORT: u16 = 443;

pub enum Report {
    Round(RoundReport),
    Batch(BatchReport),
    Failed(StartError),
    /// The prober of this path and generation ended unexpectedly (a panic):
    /// FR-REC-7 ends the daemon.
    Ended(PathKey, u64),
}

/// A path's prober: its task, aborted when the value is dropped, and its
/// commands.
pub struct Prober {
    /// Its place in the heartbeat's epochs, given up first when the prober
    /// is dropped, before its aborted task drops the queue (Codex
    /// PK13-D1).
    registration: Option<crate::heartbeat::Registration>,
    spec: Spec,
    /// Shared with the task: a rename is seen by the next socket at once
    /// (Codex PK12B-C2).
    name: Arc<Name>,
    commands: mpsc::Sender<Command>,
    _task: AbortOnDrop,
    /// The diagnostic batch running, apart from the rounds (PK12-D8): one
    /// at a time, aborted with the prober.
    batch: Option<AbortOnDrop>,
}

impl Prober {
    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    /// Joins the heartbeat's epochs from the next one (IMPL-12).
    pub fn join(&mut self, probers: &crate::heartbeat::Probers) {
        self.registration = Some(probers.register(self.commands.clone()));
    }

    /// Sends a command without waiting: `Full` leaves it to the caller to
    /// try again, `Closed` means the task is gone.
    pub fn command(&self, c: Command) -> Result<(), mpsc::error::TrySendError<Command>> {
        self.commands.try_send(c)
    }

    /// Whether a command would be taken now (the task runs and its queue
    /// has room).
    pub fn takes_commands(&self) -> bool {
        !self.commands.is_closed() && self.commands.capacity() > 0
    }

    /// Starts FR-PROBE-6's diagnostic batch `n` (the State runs one at a
    /// time; one still running is aborted): one TCP connection to port 443
    /// of each `icmp` target, in parallel, sent like a probe (bound,
    /// marked, from the path's source), each with the path's `timeout`; a
    /// SYN-ACK is a success, a reset or a timeout is not. It never touches
    /// a round's sockets.
    pub fn batch<T: From<Report> + Send + 'static>(&mut self, n: u64, tx: mpsc::Sender<T>) {
        let targets: Vec<SocketAddr> = self
            .spec
            .targets
            .iter()
            .filter_map(Target::icmp)
            .map(|a| SocketAddr::new(a, BATCH_PORT))
            .collect();
        let (spec, name) = (self.spec.clone(), Arc::clone(&self.name));
        self.batch = Some(AbortOnDrop(tokio::spawn(async move {
            let deadline = Instant::now() + spec.timeout;
            let mut attempts: FuturesUnordered<_> =
                targets.iter().map(|t| syn_ack(&spec, &name, *t, deadline)).collect();
            let mut reached = 0;
            while let Some(ok) = attempts.next().await {
                reached += usize::from(ok);
            }
            let report = BatchReport {
                path: spec.path,
                batch: n,
                reached,
                succeeded: reached >= usize::from(spec.required_reachable),
            };
            let _ = tx.send(T::from(Report::Batch(report))).await;
        })));
    }

    /// Cancels the batch running, if any.
    pub fn cancel_batch(&mut self) {
        self.batch = None;
    }

    /// A rename of the same device (FR-DISC-1): the sockets opened from now
    /// on bind the new name; health, window and schedule are unchanged.
    pub fn rename(&mut self, name: String) {
        self.spec.interface.clone_from(&name);
        *self.name.lock().unwrap_or_else(|e| e.into_inner()) = name;
    }
}

/// Starts the prober task of a path. Its work runs in an inner task, so
/// that a panic is reported ([`Report::Ended`]) rather than silent; dropping
/// the returned prober aborts both.
pub fn spawn<T: From<Report> + Send + 'static>(spec: Spec, tx: mpsc::Sender<T>) -> Prober {
    let (commands, rx) = mpsc::channel(COMMANDS);
    let name = Arc::new(Name::new(spec.interface.clone()));
    let task = {
        let spec = spec.clone();
        let name = Arc::clone(&name);
        tokio::spawn(async move {
            let (path, generation) = (spec.path, spec.generation);
            let inner_tx = tx.clone();
            let mut inner = AbortOnDrop(tokio::spawn(async move {
                if let Err(error) = run(spec.clone(), &name, rx, &inner_tx).await {
                    let _ = inner_tx
                        .send(T::from(Report::Failed(StartError {
                            path: spec.path,
                            generation: spec.generation,
                            error,
                        })))
                        .await;
                }
            }));
            if let Err(e) = (&mut inner.0).await
                && e.is_panic()
            {
                let _ = tx.send(T::from(Report::Ended(path, generation))).await;
            }
        })
    };
    Prober {
        registration: None,
        spec,
        name,
        commands,
        _task: AbortOnDrop(task),
        batch: None,
    }
}

/// The interface name sockets bind to, which a rename changes while a round
/// runs.
type Name = Mutex<String>;

async fn run<T: From<Report>>(
    spec: Spec,
    name: &Name,
    mut commands: mpsc::Receiver<Command>,
    tx: &mpsc::Sender<T>,
) -> io::Result<()> {
    let icmp = if spec.targets.iter().any(|t| matches!(t, Target::Icmp(_))) {
        Some(Arc::new(Icmp::new(&spec, name)?))
    } else {
        None
    };
    let _reader = icmp.as_ref().map(|i| {
        let i = Arc::clone(i);
        AbortOnDrop(tokio::spawn(async move { i.read_loop().await }))
    });
    loop {
        crate::test_hooks::stall("prober").await;
        let (id, commanded) = match commands.recv().await {
            None => return Ok(()),
            Some(Command::Start { round, offset }) => (round, offset),
            // A cancellation that arrives after its round's end.
            Some(Command::Cancel(_)) => continue,
            Some(Command::Token(t)) => {
                t.ack();
                continue;
            }
        };
        let started = Instant::now();
        let offset = commanded.min(crate::clock::suspend_offset_ms());
        let tally = Tally::default();
        let outcome = {
            // Dropping the round cancels its open attempts.
            let running = round(&spec, name, icmp.as_deref(), &tally);
            tokio::pin!(running);
            loop {
                tokio::select! {
                    r = &mut running => break Some(r),
                    c = commands.recv() => match c {
                        None => return Ok(()),
                        Some(Command::Cancel(r)) if r == id => break None,
                        Some(Command::Token(t)) => t.ack(),
                        Some(_) => {}
                    },
                }
            }
        };
        let ended = std::time::SystemTime::now();
        let offsets = (offset, crate::clock::suspend_offset_ms());
        let mut report = tally.report(&spec, id, (started.into_std(), offsets), outcome);
        report.ended = ended;
        if tx.send(T::from(Report::Round(report))).await.is_err() {
            return Ok(());
        }
    }
}

pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What a round's attempts gave: the completed ones as samples, and how
/// many were started.
#[derive(Default)]
struct Tally {
    samples: Mutex<Vec<Sample>>,
    started: Mutex<usize>,
}

impl Tally {
    /// The report of round `round`; `outcome` (passed, reachable) is `None`
    /// for a cancelled round, whose attempts are all cancelled.
    fn report(
        self,
        spec: &Spec,
        round: u64,
        (started, offsets): (std::time::Instant, (i64, i64)),
        outcome: Option<(bool, usize)>,
    ) -> RoundReport {
        let samples = self.samples.into_inner().unwrap_or_else(|e| e.into_inner());
        let attempts = self.started.into_inner().unwrap_or_else(|e| e.into_inner());
        let (passed, reachable) = outcome.unwrap_or_default();
        let samples = if outcome.is_some() { samples } else { Vec::new() };
        RoundReport {
            path: spec.path,
            generation: spec.generation,
            round,
            started,
            cancelled: outcome.is_none(),
            ended: std::time::SystemTime::now(),
            offsets,
            passed,
            reachable,
            canceled: attempts.saturating_sub(samples.len()),
            samples,
        }
    }
}

/// One round (FR-PROBE-4): every target concurrently, attempts in sequence,
/// early end once the outcome is certain unless `run_to_completion`.
/// Returns whether it passed and the number of reachable targets.
async fn round(spec: &Spec, name: &Name, icmp: Option<&Icmp>, tally: &Tally) -> (bool, usize) {
    let required = usize::from(spec.required_reachable);
    let mut pending: FuturesUnordered<_> = spec
        .targets
        .iter()
        .map(|t| target_attempts(spec, name, icmp, *t, tally))
        .collect();
    let total = pending.len();
    let (mut reachable, mut done) = (0, 0);
    while let Some(ok) = pending.next().await {
        done += 1;
        reachable += usize::from(ok);
        let certain = reachable >= required || reachable + (total - done) < required;
        if certain && !spec.run_to_completion {
            break;
        }
    }
    (reachable >= required, reachable)
}

/// The attempts of one target; true if any got a valid reply.
async fn target_attempts(spec: &Spec, name: &Name, icmp: Option<&Icmp>, target: Target, tally: &Tally) -> bool {
    for _ in 0..spec.attempts {
        *tally.started.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        let deadline = Instant::now() + spec.timeout;
        let outcome = match (target, icmp) {
            (Target::Icmp(addr), Some(i)) => i.attempt(addr, deadline).await,
            (Target::Tcp(addr), _) => tcp_attempt(spec, name, addr, deadline).await,
            (Target::Icmp(_), None) => Err(Loss::new("no ICMP socket")),
        };
        // One line per lost attempt, with its path and its cause, so that
        // paths probing the same target at once are told apart.
        let rtt = match outcome {
            Ok(rtt) => Some(rtt),
            Err(loss) => {
                let interface = name.lock().unwrap_or_else(|e| e.into_inner()).clone();
                debug!(
                    path = ?spec.path,
                    %interface,
                    source = %spec.source,
                    ?target,
                    cause = loss.cause,
                    error = loss.error.as_ref().map(tracing::field::display),
                    "probe attempt lost"
                );
                None
            }
        };
        tally
            .samples
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Sample { target, rtt });
        if rtt.is_some() {
            return true;
        }
        // The next attempt is sent only after the previous one timed out,
        // also when it failed early (local error).
        sleep_until(deadline).await;
    }
    false
}

/// FR-PROBE-1: non-blocking, `SO_MARK`, `SO_BINDTODEVICE` and bound source,
/// all before the first packet; the device's current name (`name`).
fn probe_socket(spec: &Spec, name: &Name, ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let domain = if spec.source.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let s = Socket::new(domain, ty, Some(protocol))?;
    s.set_nonblocking(true)?;
    s.set_mark(spec.mark)?;
    let interface = name.lock().unwrap_or_else(|e| e.into_inner()).clone();
    s.bind_device(Some(interface.as_bytes()))?;
    s.bind(&SockAddr::from(SocketAddr::new(spec.source, 0)))?;
    Ok(s)
}

/// Why an attempt got no valid reply, for the log.
struct Loss {
    cause: &'static str,
    error: Option<io::Error>,
}

impl Loss {
    fn new(cause: &'static str) -> Loss {
        Loss { cause, error: None }
    }

    fn with(cause: &'static str, error: io::Error) -> Loss {
        Loss {
            cause,
            error: Some(error),
        }
    }
}

/// How a TCP connection attempt ended.
enum Tcp {
    /// A SYN-ACK, after this long.
    Accepted(Duration),
    /// A reset, after this long.
    Refused(Duration),
    /// A timeout or a local error.
    Lost(Loss),
}

/// One TCP connection from a socket bound and marked like a probe's, closed
/// with a RST (no TIME_WAIT on the router).
async fn tcp_connect(spec: &Spec, name: &Name, target: SocketAddr, deadline: Instant) -> Tcp {
    let start = Instant::now();
    let s = match probe_socket(spec, name, Type::STREAM, Protocol::TCP) {
        Ok(s) => s,
        Err(e) => return Tcp::Lost(Loss::with("socket", e)),
    };
    let _ = s.set_linger(Some(Duration::ZERO));
    // An ICMP error ends the attempt with ECONNREFUSED as a RST does; with
    // the error queue on, only the ICMP error leaves an entry there
    // (Mythos L2, FR-PROBE-3).
    let queue = match target {
        SocketAddr::V4(_) => nix::sys::socket::setsockopt(&s, nix::sys::socket::sockopt::Ipv4RecvErr, &true),
        SocketAddr::V6(_) => nix::sys::socket::setsockopt(&s, nix::sys::socket::sockopt::Ipv6RecvErr, &true),
    };
    if let Err(e) = queue {
        return Tcp::Lost(Loss::with("error queue", e.into()));
    }
    match s.connect(&SockAddr::from(target)) {
        Ok(()) => return Tcp::Accepted(start.elapsed()),
        Err(e) if e.raw_os_error() == Some(EINPROGRESS) => {}
        Err(e) => return Tcp::Lost(Loss::with("connect", e)),
    }
    // Tokio 1.53.3 deprecates the safe constructors (RUSTSEC-2026-0386: an
    // `AsyncFd` over a borrowed or closed descriptor); this one owns its
    // socket for its whole life, and `register` would need unsafe code.
    #[allow(deprecated)]
    let fd = match AsyncFd::with_interest(s, Interest::WRITABLE) {
        Ok(fd) => fd,
        Err(e) => return Tcp::Lost(Loss::with("registration", e)),
    };
    let mut guard = match timeout_at(deadline, fd.writable()).await {
        Ok(Ok(guard)) => guard,
        Ok(Err(e)) => return Tcp::Lost(Loss::with("readiness", e)),
        Err(_) => return Tcp::Lost(Loss::new("timeout")),
    };
    let rtt = start.elapsed();
    guard.clear_ready();
    match fd.get_ref().take_error() {
        Ok(None) if fd.get_ref().peer_addr().is_ok() => Tcp::Accepted(rtt),
        Ok(Some(e)) if e.kind() == io::ErrorKind::ConnectionRefused && icmp_error_queued(fd.get_ref()) => {
            Tcp::Lost(Loss::with("ICMP error", e))
        }
        Ok(Some(e)) if e.kind() == io::ErrorKind::ConnectionRefused => Tcp::Refused(rtt),
        Ok(Some(e)) => Tcp::Lost(Loss::with("connection error", e)),
        Ok(None) => Tcp::Lost(Loss::new("writable without a peer")),
        Err(e) => Tcp::Lost(Loss::with("socket error unreadable", e)),
    }
}

/// Whether the socket's error queue holds an entry: an ICMP error (from the
/// target or any router on the path) refused the attempt, not the target's
/// RST, which queues nothing. An unreadable queue counts as an entry (a
/// loss).
fn icmp_error_queued(s: &Socket) -> bool {
    use std::os::fd::AsRawFd;
    let mut b = [0u8; 1];
    let flags = nix::sys::socket::MsgFlags::MSG_ERRQUEUE | nix::sys::socket::MsgFlags::MSG_DONTWAIT;
    !matches!(
        nix::sys::socket::recv(s.as_raw_fd(), &mut b, flags),
        Err(nix::errno::Errno::EAGAIN)
    )
}

/// TCP attempt: a SYN-ACK or a RST on the attempt's own socket is a reply;
/// anything else, including local errors, is a loss (FR-PROBE-2, 3).
async fn tcp_attempt(spec: &Spec, name: &Name, target: SocketAddr, deadline: Instant) -> Result<Duration, Loss> {
    match tcp_connect(spec, name, target, deadline).await {
        Tcp::Accepted(rtt) | Tcp::Refused(rtt) => Ok(rtt),
        Tcp::Lost(loss) => Err(loss),
    }
}

/// A diagnostic batch's connection (FR-PROBE-6): only a SYN-ACK counts; a
/// reset (a rejecting firewall, a portal) or a timeout does not.
async fn syn_ack(spec: &Spec, name: &Name, target: SocketAddr, deadline: Instant) -> bool {
    matches!(tcp_connect(spec, name, target, deadline).await, Tcp::Accepted(_))
}

struct Waiter {
    target: IpAddr,
    token: [u8; TOKEN_LEN],
    sent: Instant,
    reply: oneshot::Sender<Duration>,
}

/// The raw ICMP socket of a path and the attempts waiting for a reply,
/// keyed by sequence number.
struct Icmp {
    fd: AsyncFd<UdpSocket>,
    v6: bool,
    id: u16,
    state: Mutex<(u16, HashMap<u16, Waiter>)>,
}

impl Icmp {
    fn new(spec: &Spec, name: &Name) -> io::Result<Icmp> {
        let v6 = spec.source.is_ipv6();
        let protocol = if v6 { Protocol::ICMPV6 } else { Protocol::ICMPV4 };
        let s = probe_socket(spec, name, Type::RAW, protocol)?;
        s.attach_filter(&icmp_filter(!v6, if v6 { ECHO_REPLY_V6 } else { ECHO_REPLY_V4 }))?;
        // A raw socket is a datagram socket for send_to/recv_from; std's
        // UdpSocket offers them on initialised buffers.
        // Owned, as in `tcp_attempt` (RUSTSEC-2026-0386).
        #[allow(deprecated)]
        let fd = AsyncFd::new(UdpSocket::from(s))?;
        let [a, b, c, d] = random::<4>();
        Ok(Icmp {
            fd,
            v6,
            id: u16::from_be_bytes([a, b]),
            state: Mutex::new((u16::from_be_bytes([c, d]), HashMap::new())),
        })
    }

    async fn attempt(&self, target: IpAddr, deadline: Instant) -> Result<Duration, Loss> {
        let token = random::<TOKEN_LEN>();
        let (tx, rx) = oneshot::channel();
        let seq = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.0 = st.0.wrapping_add(1);
            let seq = st.0;
            st.1.insert(
                seq,
                Waiter {
                    target,
                    token,
                    sent: Instant::now(),
                    reply: tx,
                },
            );
            seq
        };
        let _cleanup = Unregister(self, seq);
        let packet = echo_request(self.v6, self.id, seq, &token);
        if let Err(e) = self.fd.get_ref().send_to(&packet, SocketAddr::new(target, 0)) {
            return Err(Loss::with("send", e));
        }
        match timeout_at(deadline, rx).await {
            Ok(Ok(rtt)) => Ok(rtt),
            Ok(Err(_)) => Err(Loss::new("reply channel closed")),
            Err(_) => Err(Loss::new("timeout")),
        }
    }

    async fn read_loop(&self) {
        let mut buf = [0u8; 2048];
        loop {
            let Ok(mut guard) = self.fd.readable().await else {
                return;
            };
            // Every receipt counts towards the batch, a failed one too, and
            // only an emptied socket skips the yield (Mythos I10).
            let mut read = 0;
            let mut emptied = false;
            while read < BATCH {
                match guard.try_io(|fd| fd.get_ref().recv_from(&mut buf)) {
                    Ok(Ok((len, from))) => self.deliver(&buf[..len], from.ip()),
                    Ok(Err(_)) => {}
                    Err(_) => {
                        emptied = true;
                        break;
                    }
                }
                read += 1;
            }
            if !emptied {
                tokio::task::yield_now().await;
            }
        }
    }

    /// FR-PROBE-3: source equal to the target, identifier, sequence of an
    /// open attempt, token, and (IPv4) a valid checksum.
    fn deliver(&self, packet: &[u8], from: IpAddr) {
        let Some(reply) = parse_echo_reply(self.v6, packet, from) else {
            return;
        };
        if reply.id != self.id {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let matches =
            st.1.get(&reply.seq)
                .is_some_and(|w| w.target == reply.source && w.token == reply.token);
        if matches && let Some(w) = st.1.remove(&reply.seq) {
            let _ = w.reply.send(w.sent.elapsed());
        }
    }
}

/// Removes an attempt's waiter when the attempt ends (reply, timeout or
/// cancellation), so that late replies match nothing.
struct Unregister<'a>(&'a Icmp, u16);

impl Drop for Unregister<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner()).1.remove(&self.1);
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // getrandom fails only without any entropy source; zeros still work
    // as identifiers, only less unpredictable.
    let _ = getrandom::fill(&mut b);
    b
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Echo request with identifier, sequence and token. The kernel computes the
/// checksum of ICMPv6 raw sockets itself.
pub fn echo_request(v6: bool, id: u16, seq: u16, token: &[u8; TOKEN_LEN]) -> Vec<u8> {
    let mut p = vec![if v6 { 128 } else { 8 }, 0, 0, 0];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(token);
    if !v6 {
        let c = checksum(&p);
        p[2..4].copy_from_slice(&c.to_be_bytes());
    }
    p
}

#[derive(Debug, PartialEq, Eq)]
pub struct EchoReply {
    pub source: IpAddr,
    pub id: u16,
    pub seq: u16,
    pub token: [u8; TOKEN_LEN],
}

/// Parses what a raw ICMP socket received. IPv4 raw sockets deliver the IP
/// header and receive messages before the kernel validates the checksum;
/// IPv6 raw sockets deliver only the ICMPv6 message, already validated.
pub fn parse_echo_reply(v6: bool, packet: &[u8], from: IpAddr) -> Option<EchoReply> {
    let (source, icmp) = if v6 {
        (from, packet)
    } else {
        let ihl = usize::from(*packet.first()? & 0x0f) * 4;
        if packet.len() < ihl.max(20) {
            return None;
        }
        (
            IpAddr::from([packet[12], packet[13], packet[14], packet[15]]),
            &packet[ihl..],
        )
    };
    if icmp.len() < 8 + TOKEN_LEN || icmp[0] != if v6 { 129 } else { 0 } || icmp[1] != 0 {
        return None;
    }
    if !v6 && checksum(icmp) != 0 {
        return None;
    }
    Some(EchoReply {
        source,
        id: u16::from_be_bytes([icmp[4], icmp[5]]),
        seq: u16::from_be_bytes([icmp[6], icmp[7]]),
        token: icmp[8..8 + TOKEN_LEN].try_into().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_reply(src: [u8; 4], request: &[u8]) -> Vec<u8> {
        let mut icmp = request.to_vec();
        icmp[0] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        let c = checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0];
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&[192, 0, 2, 2]);
        ip.extend_from_slice(&icmp);
        ip
    }

    /// The socket filter on real raw sockets over loopback: a message of
    /// another type, or of the type with another code, never reaches the
    /// socket; the type with code 0 does. Needs CAP_NET_RAW (skipped
    /// without it).
    #[test]
    fn icmp_filter_passes_only_the_type_with_code_0() {
        for (v6, ty) in [(false, ECHO_REPLY_V4), (true, ECHO_REPLY_V6), (true, 134)] {
            let (domain, protocol, to) = if v6 {
                (
                    Domain::IPV6,
                    Protocol::ICMPV6,
                    SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
                )
            } else {
                (
                    Domain::IPV4,
                    Protocol::ICMPV4,
                    SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
                )
            };
            let receiver = match Socket::new(domain, Type::RAW, Some(protocol)) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
                Err(e) => panic!("raw socket: {e}"),
            };
            receiver.attach_filter(&icmp_filter(!v6, ty)).unwrap();
            receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let receiver = UdpSocket::from(receiver);
            let sender = UdpSocket::from(Socket::new(domain, Type::RAW, Some(protocol)).unwrap());
            let marker = random::<TOKEN_LEN>();
            // Types the kernel itself ignores, so that nothing answers them.
            let message = |ty: u8, code: u8, tag: u8| {
                let mut p = vec![ty, code, 0, 0, 0, 0, 0, tag];
                p.extend_from_slice(&marker);
                if !v6 {
                    let c = checksum(&p);
                    p[2..4].copy_from_slice(&c.to_be_bytes());
                }
                p
            };
            for (t, code, tag) in [(ty, 1, 1), (42, 0, 2), (ty, 0, 3)] {
                sender.send_to(&message(t, code, tag), to).unwrap();
            }
            let mut buf = [0u8; 2048];
            let tag = loop {
                let (len, _) = receiver
                    .recv_from(&mut buf)
                    .expect("the message of the type with code 0");
                let icmp = if v6 {
                    &buf[..len]
                } else {
                    &buf[usize::from(buf[0] & 0xf) * 4..len]
                };
                if icmp.len() == 8 + TOKEN_LEN && icmp[8..] == marker {
                    break icmp[7];
                }
            };
            assert_eq!(tag, 3, "v6 {v6}, type {ty}");
        }
    }

    #[test]
    fn echo_request_checksum_is_valid() {
        let req = echo_request(false, 0x1234, 7, &[0xab; TOKEN_LEN]);
        assert_eq!(checksum(&req), 0);
        assert_eq!(req.len(), 8 + TOKEN_LEN);
        assert_eq!(echo_request(true, 1, 2, &[0; TOKEN_LEN])[0], 128);
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        let token = [0x5a; TOKEN_LEN];
        let reply = ipv4_reply([1, 1, 1, 1], &echo_request(false, 0x1234, 7, &token));
        crate::fuzzing::seed("network", "echo-v4", Some(0), &reply);
        let mut v6 = echo_request(true, 9, 10, &token);
        v6[0] = 129;
        crate::fuzzing::seed("network", "echo-v6", Some(1), &v6);
    }

    #[test]
    fn replies_are_parsed_and_validated() {
        let token = [0x5a; TOKEN_LEN];
        let req = echo_request(false, 0x1234, 7, &token);
        let reply = ipv4_reply([1, 1, 1, 1], &req);
        let r = parse_echo_reply(false, &reply, "9.9.9.9".parse().unwrap()).unwrap();
        // The source comes from the IP header, not from recvfrom.
        assert_eq!(
            r,
            EchoReply {
                source: "1.1.1.1".parse().unwrap(),
                id: 0x1234,
                seq: 7,
                token
            }
        );
        let mut bad = reply.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            parse_echo_reply(false, &bad, "1.1.1.1".parse().unwrap()),
            None,
            "bad checksum"
        );
        let mut request_echoed = reply;
        request_echoed[20] = 8;
        assert_eq!(
            parse_echo_reply(false, &request_echoed, "1.1.1.1".parse().unwrap()),
            None,
            "not a reply"
        );
        let mut v6 = echo_request(true, 9, 10, &token);
        v6[0] = 129;
        let r = parse_echo_reply(true, &v6, "2620:fe::fe".parse().unwrap()).unwrap();
        assert_eq!((r.id, r.seq), (9, 10));
    }
}
