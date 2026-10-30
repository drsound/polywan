//! The neighbour and forwarding-database subscription of FR-OFL-5's
//! trigger (design note 11 D6): its own socket on `RTNLGRP_NEIGH`, with a
//! receive buffer past `rmem_max` (Fable PK11-F7), so that neighbour churn
//! never overflows the routing subscription. It forwards only the entries
//! of the devices the State watches (a neighbour's device, a forwarding
//! database's bridge), parsed in the task, so that other devices' churn
//! costs the State nothing. It dumps after subscribing (a change between
//! both is in either), and again when the watched devices change or the
//! State asks for it (the cache lost a live entry, security review 11a
//! 3b2 M1); a dump is streamed and keeps at most the cache's bound per kind
//! (M2). A lost notification, an undecodable one (I4), a failed dump or a
//! broken socket is reported, and the subscription starts again with a new
//! dump, at once the first time and after a growing pause while losses
//! repeat (M2). The State runs it only while offload can be active (I3),
//! supervised by [`supervised`] (L2).

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use netlink_packet_route::neighbour::NeighbourMessage;
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::{Message, Notification, Subscription, dump_each, groups};
use crate::offload::neigh::{CAPACITY, Entry};

/// What the subscription forwards.
#[derive(Debug)]
pub enum Neighbours {
    /// A dump begins: the entries until [`Neighbours::Synced`] are its own.
    DumpBegins,
    /// A part of a dump: fills the cache without retiring.
    Dump(Vec<Entry>),
    /// The dump is complete (Codex PK11A-R21: parts are bounded, only this
    /// marker ends a resynchronisation) for the devices `watched`;
    /// `complete`: every entry of theirs fitted in the bound.
    Synced { watched: BTreeSet<u32>, complete: bool },
    /// Entries notified, each with whether it is a deletion.
    Notifications(Vec<(Entry, bool)>),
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
/// (Fable PK11A-F30: a large dump that keeps answering is not cut).
const IDLE: Duration = Duration::from_secs(10);

/// The pause after repeated losses grows from 1 s to this.
const RETRY_MAX: Duration = Duration::from_secs(30);

/// Losses closer than this to the previous one make the pause grow.
const STABLE: Duration = Duration::from_secs(60);

/// The least time between two dumps, after one whose entries fitted and
/// after one that overflowed the bound.
const SPACING: Duration = Duration::from_secs(1);
const SPACING_OVERFLOW: Duration = Duration::from_secs(30);

/// Dumps the neighbours of both families and the forwarding databases,
/// keeping the entries of `watched`, at most [`CAPACITY`] of each kind;
/// returns them and whether they all fitted.
async fn dump(watched: &BTreeSet<u32>) -> Result<(Vec<Entry>, bool), String> {
    let mut out = Vec::new();
    let mut complete = true;
    for family in [AddressFamily::Unspec, AddressFamily::Bridge] {
        let mut m = NeighbourMessage::default();
        m.header.family = family;
        let mut kept = 0;
        let interrupted = dump_each(Message::Route(RouteNetlinkMessage::GetNeighbour(m)), IDLE, |m| {
            if let Message::Route(m) = m
                && let Some((e, false)) = Entry::parse(&m)
                && watched.contains(&e.device())
            {
                if kept < CAPACITY {
                    kept += 1;
                    out.push(e);
                } else {
                    complete = false;
                }
            }
            ControlFlow::Continue(())
        })
        .await
        .map_err(|e| e.to_string())?;
        if interrupted {
            return Err("the neighbour dump was interrupted".into());
        }
    }
    Ok((out, complete))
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
        let lost = match Subscription::new(&[groups::NEIGH], receive_buffer) {
            Ok(sub) => match follow(sub.strict(), &mut control, &send).await {
                Some(lost) => lost,
                None => return,
            },
            Err(e) => format!("neighbour subscription: {e}"),
        };
        if !send(Neighbours::Lost(lost)).await {
            return;
        }
        let now = Instant::now();
        pause = if last_loss.is_some_and(|l| now - l < STABLE) {
            (pause * 2).clamp(Duration::from_secs(1), RETRY_MAX)
        } else {
            Duration::ZERO
        };
        last_loss = Some(now);
    }
}

/// The result of a dump: the devices it read, their entries and whether
/// they all fitted.
type DumpResult = Result<(BTreeSet<u32>, Vec<Entry>, bool), String>;

/// Forwards the notifications, and dumps at the start, when the watched
/// devices change and when the State asks, concurrently, so that a long
/// dump never holds a notification back (Codex PK11A-R25): the State takes
/// a dump's entries only for what no notification since its beginning
/// touched (R26). Returns why notifications were lost, `None` when the
/// State is gone.
async fn follow<F, Fut>(mut sub: Subscription, control: &mut Control, send: &F) -> Option<String>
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
                return None;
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
                    Err(e) => return Some(format!("neighbour subscription: {e}")),
                };
                let (more, _) = match sub.drain(BATCH) {
                    Ok(m) => m,
                    Err(e) => return Some(format!("neighbour subscription: {e}")),
                };
                let mut batch = Vec::new();
                let mut overrun = false;
                {
                    let watched = control.watched.borrow();
                    for n in std::iter::once(first).chain(more) {
                        match n {
                            Notification::Message {
                                message: Message::Route(m),
                                ..
                            } => batch.extend(Entry::parse(&m).filter(|(e, _)| watched.contains(&e.device()))),
                            Notification::Message { .. } => {}
                            Notification::Overrun => overrun = true,
                        }
                    }
                }
                if !batch.is_empty() && !send(Neighbours::Notifications(batch)).await {
                    return None;
                }
                if overrun {
                    return Some("neighbour notifications were lost (ENOBUFS)".to_owned());
                }
            }
            done = dump_done => {
                dumping = None;
                let (watched, entries, complete) = match done {
                    Ok(d) => d,
                    Err(e) => return Some(format!("neighbour dump: {e}")),
                };
                // In bounded parts, so that the State handles other work
                // between them.
                for part in entries.chunks(BATCH) {
                    if !send(Neighbours::Dump(part.to_vec())).await {
                        return None;
                    }
                }
                if !send(Neighbours::Synced { watched, complete }).await {
                    return None;
                }
                allowed = Instant::now() + if complete { SPACING } else { SPACING_OVERFLOW };
                // A dump asked for meanwhile keeps the spacing (Codex
                // PK11A-R31).
                due = due.map(|d| d.max(allowed));
            }
            changed = control.watched.changed() => {
                if changed.is_err() {
                    return None;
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
/// suspended until a new dump (security review 11a 3b2, L2).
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
