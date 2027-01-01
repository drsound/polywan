//! The neighbour and forwarding-database subscription of FR-OFL-5's
//! trigger: its own socket on `RTNLGRP_NEIGH`, with a
//! receive buffer past `rmem_max`, so that neighbour churn
//! never overflows the routing subscription. It forwards only the entries
//! of the devices the State watches (a neighbour's device, a forwarding
//! database's bridge), parsed in the task, so that other devices' churn
//! costs the State nothing. It dumps after subscribing (a change between
//! both is in either), and again when the watched devices change or the
//! State asks for it (the cache lost a live entry); a dump is streamed and
//! keeps at most the cache's bound per kind. A lost notification, an
//! undecodable one, a failed dump or a broken socket is reported, and the
//! subscription starts again with a new dump, at once the first time and after
//! a growing pause while losses repeat. The State runs it only while offload
//! can be active, supervised by [`supervised`].

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use netlink_packet_route::neighbour::{NeighbourAttribute, NeighbourMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::{KernelError, Message, Notification, Subscription, dump_each, groups};
use crate::offload::neigh::{CAPACITY, Entry};

/// What the subscription forwards.
#[derive(Debug)]
pub enum Neighbours {
    /// A dump begins: the entries until [`Neighbours::Synced`] are its own.
    DumpBegins,
    /// A part of a dump: fills the cache without retiring.
    Dump(Vec<Entry>),
    /// The dump is complete (parts are bounded, only this marker ends a
    /// resynchronisation) for the devices `watched`;
    /// `complete`: every entry of theirs fitted in the bound.
    Synced { watched: BTreeSet<u32>, complete: bool },
    /// Entries notified, each with whether it is a deletion.
    Notifications(Vec<(Entry, bool)>),
    /// Neighbours deleted or failed, by device and address: no link-layer
    /// address to send to.
    Unresolved(Vec<(u32, IpAddr)>),
    /// Notifications were lost, or the subscription failed (FR-OFL-9): a
    /// dump follows once it works again.
    Lost(String),
}

/// What the State tells the subscription.
#[derive(Clone, Debug)]
struct Control {
    /// The devices whose entries are forwarded, by index; a change is
    /// followed by a dump.
    watched: watch::Receiver<BTreeSet<u32>>,
    /// Asks for a dump (the cache evicted a live entry).
    reseed: Arc<Notify>,
}

/// The most entries forwarded at once.
const BATCH: usize = 256;

/// The longest a dump may go without an answer before it counts as failed
/// (a large dump that keeps answering is not cut).
const IDLE: Duration = Duration::from_secs(10);

/// The pause after repeated losses grows from 1 s to this.
const RETRY_MAX: Duration = Duration::from_secs(30);

/// Losses closer than this to the previous one make the pause grow.
const STABLE: Duration = Duration::from_secs(60);

/// The least time between two dumps, after one whose entries fitted and
/// after one that overflowed the bound.
const SPACING: Duration = Duration::from_secs(1);
const SPACING_OVERFLOW: Duration = Duration::from_secs(30);

/// `ENODEV`: a watched device gone since the State's last view.
const ENODEV: i32 = 19;

/// Dumps the neighbours of both families, and the forwarding database of
/// each watched device as a bridge, filtered in the kernel (another bridge's flooded table costs
/// nothing; the bridge dump restarts from its beginning at each part, so
/// that a million entries take minutes), keeping the entries of
/// `watched`; it stops past [`CAPACITY`] entries of a kind. Returns them
/// and whether they all fitted. The kernel never flagged these dumps as
/// interrupted and an incomplete dump is harmless (an unknown entry
/// retires), so the flag is not read.
async fn dump(watched: &BTreeSet<u32>) -> Result<(Vec<Entry>, bool), String> {
    let mut out = Vec::new();
    let mut complete = true;
    let mut requests = vec![(AddressFamily::Unspec, None)];
    requests.extend(watched.iter().map(|d| (AddressFamily::Bridge, Some(*d))));
    let mut kept = [0usize; 2];
    for (family, master) in requests {
        let kind = usize::from(master.is_some());
        if kept[kind] > CAPACITY {
            continue;
        }
        let mut m = NeighbourMessage::default();
        m.header.family = family;
        if let Some(d) = master {
            m.attributes.push(NeighbourAttribute::Controller(d));
        }
        let result = dump_each(Message::Route(RouteNetlinkMessage::GetNeighbour(m)), IDLE, |m| {
            if let Message::Route(m) = m
                && let Some((e, false)) = Entry::parse(&m)
                && watched.contains(&e.device())
            {
                kept[kind] += 1;
                if kept[kind] > CAPACITY {
                    complete = false;
                    return ControlFlow::Break(());
                }
                out.push(e);
            }
            ControlFlow::Continue(())
        })
        .await;
        match result {
            Ok(_) => {}
            Err(e) if master.is_some() && e.errno == ENODEV => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok((out, complete))
}

/// Those of `wanted`, by device and address, that have a link-layer address
/// now.
pub async fn resolved(wanted: &BTreeSet<(u32, IpAddr)>) -> Result<BTreeSet<(u32, IpAddr)>, KernelError> {
    let mut out = BTreeSet::new();
    let filter = Message::Route(RouteNetlinkMessage::GetNeighbour(NeighbourMessage::default()));
    dump_each(filter, IDLE, |m| {
        if let Message::Route(m) = m
            && let Some((Entry::Neighbour { ifindex, address, .. }, false)) = Entry::parse(&m)
            && wanted.contains(&(ifindex, address))
        {
            out.insert((ifindex, address));
        }
        ControlFlow::Continue(())
    })
    .await?;
    Ok(out)
}

/// Runs the subscription, forwarding through `send`; returns when `send`
/// fails (the State is gone) or the State drops `control`'s sender.
async fn run<F, Fut>(receive_buffer: usize, mut control: Control, send: F)
where
    F: Fn(Neighbours) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut pause = Duration::ZERO;
    let mut last_loss: Option<Instant> = None;
    loop {
        tokio::time::sleep(pause).await;
        let mut synced = false;
        let lost = match Subscription::new(&[groups::NEIGH], receive_buffer) {
            Ok(sub) => match follow(sub.strict(), &mut control, &send, &mut synced).await {
                End::Lost(lost) => lost,
                End::Gone => return,
            },
            Err(e) => format!("neighbour subscription: {e}"),
        };
        if !send(Neighbours::Lost(lost)).await {
            return;
        }
        // The pause grows while losses repeat within a minute, or while no
        // dump completes between them.
        let now = Instant::now();
        pause = if synced && last_loss.is_none_or(|l| now - l >= STABLE) {
            Duration::ZERO
        } else {
            (pause * 2).clamp(Duration::from_secs(1), RETRY_MAX)
        };
        last_loss = Some(now);
    }
}

/// How following ended.
enum End {
    /// Notifications were lost, or the subscription or a dump failed.
    Lost(String),
    /// The State is gone.
    Gone,
}

/// The result of a dump: the devices it read, their entries and whether
/// they all fitted.
type DumpResult = Result<(BTreeSet<u32>, Vec<Entry>, bool), String>;

/// Forwards `first` and, when `all`, every notification queued up to the
/// fence's marker (otherwise at most a batch more), the watched devices'
/// only.
async fn forward<F, Fut>(
    sub: &mut Subscription,
    first: Option<Notification>,
    all: bool,
    watched: &watch::Receiver<BTreeSet<u32>>,
    send: &F,
) -> Result<(), End>
where
    F: Fn(Neighbours) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut pending: Vec<Notification> = first.into_iter().collect();
    loop {
        let (more, drained) = sub
            .drain(BATCH)
            .map_err(|e| End::Lost(format!("neighbour subscription: {e}")))?;
        pending.extend(more);
        let mut batch = Vec::new();
        let mut unresolved = Vec::new();
        let mut overrun = false;
        {
            let watched = watched.borrow();
            for n in pending.drain(..) {
                match n {
                    Notification::Message {
                        message: Message::Route(m),
                        ..
                    } => {
                        batch.extend(Entry::parse(&m).filter(|(e, _)| watched.contains(&e.device())));
                        unresolved.extend(Entry::unresolved(&m).filter(|(d, _)| watched.contains(d)));
                    }
                    // A strict subscription fails on undecodable messages.
                    Notification::Message { .. } | Notification::Undecodable(_) => {}
                    Notification::Overrun => overrun = true,
                }
            }
        }
        if !batch.is_empty() && !send(Neighbours::Notifications(batch)).await {
            return Err(End::Gone);
        }
        if !unresolved.is_empty() && !send(Neighbours::Unresolved(unresolved)).await {
            return Err(End::Gone);
        }
        if overrun {
            return Err(End::Lost("neighbour notifications were lost (ENOBUFS)".to_owned()));
        }
        if drained || !all {
            return Ok(());
        }
    }
}

/// Forwards the notifications, and dumps at the start, when the watched
/// devices change and when the State asks, concurrently, so that a long
/// dump never holds a notification back: the State takes
/// a dump's entries only for what no notification since its beginning
/// touched, and every notification queued when a dump completes is
/// forwarded before its entries, up to the subscription's fence; neither the notifications nor
/// a dump's completion take priority. Sets `synced` when a dump completes.
async fn follow<F, Fut>(mut sub: Subscription, control: &mut Control, send: &F, synced: &mut bool) -> End
where
    F: Fn(Neighbours) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut due = Some(Instant::now());
    let mut allowed = Instant::now();
    let mut dumping: Option<std::pin::Pin<Box<dyn std::future::Future<Output = DumpResult> + Send>>> = None;
    loop {
        if dumping.is_none()
            && let Some(at) = due
            && at <= Instant::now()
        {
            due = None;
            let watched = control.watched.borrow_and_update().clone();
            if !send(Neighbours::DumpBegins).await {
                return End::Gone;
            }
            dumping = Some(Box::pin(async move {
                let (entries, complete) = dump(&watched).await?;
                Ok((watched, entries, complete))
            }));
        }
        let wake = due.filter(|_| dumping.is_none());
        let dump_done = async {
            match dumping.as_mut() {
                Some(d) => d.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            n = sub.next() => {
                let first = match n {
                    Ok(n) => n,
                    Err(e) => return End::Lost(format!("neighbour subscription: {e}")),
                };
                if let Err(end) = forward(&mut sub, Some(first), false, &control.watched, send).await {
                    return end;
                }
            }
            done = dump_done => {
                dumping = None;
                let (watched, entries, complete) = match done {
                    Ok(d) => d,
                    Err(e) => return End::Lost(format!("neighbour dump: {e}")),
                };
                // What was queued at the completion, up to the fence's
                // marker, so that sustained notifications cannot hold the
                // dump's entries back.
                if let Err(e) = sub.mark() {
                    return End::Lost(format!("neighbour subscription: {e}"));
                }
                if let Err(end) = forward(&mut sub, None, true, &control.watched, send).await {
                    return end;
                }
                // In bounded parts, so that the State handles other work
                // between them.
                let mut entries = entries.into_iter();
                loop {
                    let part: Vec<_> = entries.by_ref().take(BATCH).collect();
                    if part.is_empty() {
                        break;
                    }
                    if !send(Neighbours::Dump(part)).await {
                        return End::Gone;
                    }
                }
                if !send(Neighbours::Synced { watched, complete }).await {
                    return End::Gone;
                }
                *synced = true;
                allowed = Instant::now() + if complete { SPACING } else { SPACING_OVERFLOW };
                // A dump asked for meanwhile keeps the spacing.
                due = due.map(|d| d.max(allowed));
            }
            changed = control.watched.changed() => {
                if changed.is_err() {
                    return End::Gone;
                }
                due = Some(allowed.max(Instant::now()));
            }
            () = control.reseed.notified() => {
                due.get_or_insert(allowed.max(Instant::now()));
            }
            () = tokio::time::sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {}
        }
    }
}

/// Runs [`run`] in a task of its own and starts it again, after
/// [`RETRY_MAX`], if it ends otherwise than by the State's going (a panic):
/// the State hears of it as lost notifications, so that offload is
/// suspended until a new dump.
async fn supervised<F, Fut>(receive_buffer: usize, control: Control, send: F)
where
    F: Fn(Neighbours) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    loop {
        let mut task = crate::probe::AbortOnDrop(tokio::spawn(run(receive_buffer, control.clone(), send.clone())));
        match (&mut task.0).await {
            Ok(()) => return,
            Err(e) => {
                if !send(Neighbours::Lost(format!("the neighbour subscription ended: {e}"))).await {
                    return;
                }
                tokio::time::sleep(RETRY_MAX).await;
            }
        }
    }
}

/// A running subscription, ended when dropped.
pub struct Handle {
    /// Tells its messages from those of a subscription ended before.
    pub generation: u64,
    watched: watch::Sender<BTreeSet<u32>>,
    reseed: Arc<Notify>,
    _task: crate::probe::AbortOnDrop,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").field("generation", &self.generation).finish()
    }
}

impl Handle {
    /// Starts [`supervised`] on `runtime`, watching `watched`.
    pub fn spawn<F, Fut>(
        runtime: &tokio::runtime::Handle,
        receive_buffer: usize,
        generation: u64,
        watched: BTreeSet<u32>,
        send: F,
    ) -> Handle
    where
        F: Fn(Neighbours) -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = bool> + Send + 'static,
    {
        let (tx, rx) = watch::channel(watched);
        let reseed = Arc::new(Notify::new());
        let control = Control {
            watched: rx,
            reseed: Arc::clone(&reseed),
        };
        Handle {
            generation,
            watched: tx,
            reseed,
            _task: crate::probe::AbortOnDrop(runtime.spawn(supervised(receive_buffer, control, send))),
        }
    }

    /// The watched devices are now `watched`: a dump follows.
    pub fn watch(&self, watched: BTreeSet<u32>) {
        self.watched.send_replace(watched);
    }

    /// Asks for a dump.
    pub fn reseed(&self) {
        self.reseed.notify_one();
    }
}
