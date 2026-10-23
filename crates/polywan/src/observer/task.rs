//! The Observer task (SPEC.md §12.2, design note 7 D2): it owns the
//! subscribed rtnetlink and nftables sockets, the Router Advertisement
//! listener's channel and the dump socket, and forwards to the State, in
//! order, the notifications, the results of the dumps the State requests
//! and the Reconciler's completions. It holds no view: the State applies
//! what it forwards.
//!
//! **Observation fence.** The kernel queues a mutation's notification on
//! the subscribed socket before it acknowledges the request, so a
//! completion of the Reconciler, forwarded only after every datagram
//! already queued on the socket, follows the notifications of its own
//! mutations and of anything that happened after them: the State never
//! needs to apply an acknowledged mutation to its view, and never re-adds
//! one that a third party removed meanwhile. While a dump runs the
//! subscription is not read: the notifications received meanwhile follow
//! the dump's result.

use tokio::sync::mpsc;

use crate::heartbeat::Token;
use crate::inbox::Item;
use crate::netlink::{Client, KernelError, Notification, Subscription, nftables};
use crate::reconcile::Executed;
use crate::system::{Scope, System};

use super::{Reread, View};

/// The notifications forwarded in one item at most, a bound that keeps the
/// State's inbox in bytes.
const BATCH: usize = 1000;

/// What the State asks of the Observer.
pub enum Request {
    /// A full resynchronisation; `old` is the State's view when it asked
    /// (§12.2: entries it lacks are confirmed by a second read).
    Resync {
        scope: Scope,
        old: Box<System>,
    },
    Reread {
        scope: Scope,
        tables: Vec<Reread>,
    },
    /// The rules of both families (PK7-D17).
    Rules,
    /// A Reconciler's completion, forwarded behind the notifications.
    Fence(Executed),
    Token(Token),
}

/// What the Observer forwards to the State.
pub enum Observed {
    /// Notifications in the order received; an overrun among them.
    Notifications(Vec<Notification>),
    Resynced(Result<View, KernelError>),
    Reread(Result<super::Tables, KernelError>),
    Rules(Result<Vec<netlink_packet_route::RouteNetlinkMessage>, KernelError>),
    /// Router Advertisements arrived on this interface.
    RouterAdvertisement(u32),
    Nftables(nftables::Event),
    Executed(Executed),
    /// An `nft` child of PolyWAN's ended; the transactions it committed
    /// were forwarded before this (PK7-D15).
    Retired(u32),
}

/// The Observer's sockets and channels.
pub struct Observer {
    pub routes: Subscription,
    pub nftables: nftables::Subscription,
    pub advertisements: mpsc::UnboundedReceiver<u32>,
    pub dumper: Client,
    /// The `nft` children that ended (`nftctl::retirements`).
    pub retired: mpsc::UnboundedReceiver<u32>,
}

/// Runs the Observer until the State's inbox closes; an error of a socket
/// ends it (FR-REC-7: the State then exits). While a dump runs, and between
/// the bounded items of a drain, it keeps forwarding nftables notifications
/// (FR-KS-8's repair does not wait for a dump) and takes the requests that
/// arrive: a token is acknowledged at once when no work is queued before
/// it, otherwise it waits behind that work (IMPL-12, PK7-D14).
pub async fn run(
    mut o: Observer,
    mut requests: mpsc::Receiver<Request>,
    state: mpsc::Sender<Item>,
) -> Result<(), String> {
    let send = |item: Observed| {
        let state = state.clone();
        async move {
            state
                .send(Item::Observed(item))
                .await
                .map_err(|_| "the State's inbox closed".to_owned())
        }
    };
    // Requests taken while busy, in their order.
    let mut queued: std::collections::VecDeque<Request> = std::collections::VecDeque::new();
    let take = |r: Request, queued: &mut std::collections::VecDeque<Request>| match r {
        Request::Token(t) if queued.is_empty() => t.ack(),
        r => queued.push_back(r),
    };
    loop {
        let request = match queued.pop_front() {
            Some(r) => Some(r),
            None => tokio::select! {
                biased;
                r = requests.recv() => match r {
                    Some(r) => Some(r),
                    None => return Ok(()),
                },
                n = o.routes.next() => {
                    let first = n.map_err(|e| format!("netlink subscription: {e}"))?;
                    let mut all = vec![first];
                    all.extend(o.routes.drain(BATCH).map_err(|e| format!("netlink subscription: {e}"))?.0);
                    forward(all, &send).await?;
                    None
                }
                e = o.nftables.next() => {
                    let e = e.map_err(|e| format!("nftables subscription: {e}"))?;
                    send(Observed::Nftables(e)).await?;
                    None
                }
                Some(i) = o.advertisements.recv() => {
                    send(Observed::RouterAdvertisement(i)).await?;
                    None
                }
                // The kernel queued an `nft` child's notifications before
                // its acknowledgement, so before the child could end: they
                // are forwarded first.
                Some(pid) = o.retired.recv() => {
                    for e in o.nftables.drain().map_err(|e| format!("nftables subscription: {e}"))? {
                        send(Observed::Nftables(e)).await?;
                    }
                    send(Observed::Retired(pid)).await?;
                    None
                }
            },
        };
        let Some(r) = request else { continue };
        if let Request::Token(t) = r {
            t.ack();
            continue;
        }
        // Everything already queued on the subscribed socket first (the
        // fence), in bounded items.
        loop {
            let (chunk, empty) = o
                .routes
                .drain(BATCH)
                .map_err(|e| format!("netlink subscription: {e}"))?;
            forward(chunk, &send).await?;
            while let Ok(r) = requests.try_recv() {
                take(r, &mut queued);
            }
            if empty {
                break;
            }
        }
        // A dump runs while nftables notifications and requests are served.
        macro_rules! dumping {
            ($fut:expr) => {{
                let fut = $fut;
                tokio::pin!(fut);
                loop {
                    tokio::select! {
                        biased;
                        r = &mut fut => break r,
                        e = o.nftables.next() => {
                            let e = e.map_err(|e| format!("nftables subscription: {e}"))?;
                            send(Observed::Nftables(e)).await?;
                        }
                        Some(r) = requests.recv() => take(r, &mut queued),
                    }
                }
            }};
        }
        match r {
            Request::Resync { scope, old } => {
                let v = dumping!(super::resync(&o.dumper, &scope, &old));
                send(Observed::Resynced(v)).await?;
            }
            Request::Reread { scope, tables } => {
                let v = dumping!(super::reread(&o.dumper, &scope, &tables));
                send(Observed::Reread(v)).await?;
            }
            Request::Rules => {
                let v = dumping!(super::rules(&o.dumper));
                send(Observed::Rules(v)).await?;
            }
            Request::Fence(done) => send(Observed::Executed(done)).await?,
            Request::Token(t) => t.ack(),
        }
    }
}

/// Forwards notifications in items of at most [`BATCH`].
async fn forward<F, Fut>(all: Vec<Notification>, send: &F) -> Result<(), String>
where
    F: Fn(Observed) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let mut all = all.into_iter().peekable();
    while all.peek().is_some() {
        let chunk: Vec<Notification> = all.by_ref().take(BATCH).collect();
        send(Observed::Notifications(chunk)).await?;
    }
    Ok(())
}
