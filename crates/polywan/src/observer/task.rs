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
//! one that a third party removed meanwhile. The drain stops at a marker
//! whose answer the kernel queues behind what was queued when the
//! completion arrived, so that sustained notifications cannot prolong it
//! (PK7-D14). While a dump runs the subscription is not read: the
//! notifications received meanwhile follow the dump's result.

use tokio::sync::mpsc;
use tracing::debug;

use crate::heartbeat::Token;
use crate::inbox::Item;
use crate::netlink::{Client, KernelError, Notification, Subscription, nftables};
use crate::reconcile::Executed;
use crate::system::{Scope, System};

use super::{Reread, View};

/// The notifications forwarded in one item at most, a bound that keeps the
/// State's inbox in bytes.
const BATCH: usize = 1000;

/// The Router Advertisement reports forwarded at most in one item, beside
/// a subscription's item too, so that they cannot hold the loop (PK7-R8):
/// one item, so one pass of the State, however many reports wait (19h C1).
const ADVERTISEMENTS: usize = 64;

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
    /// The rules of both families (PK7-D17); those of `absent` that the
    /// first dump lacks are confirmed by a second one (PK7-D24).
    Rules {
        absent: Vec<crate::netlink::msg::ObservedRule>,
    },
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
    /// Router Advertisements arrived from routers on interfaces (one entry
    /// per window and pair, PK12-D6), in the order reported.
    RouterAdvertisements(Vec<crate::ra::Advertisement>),
    Nftables(nftables::Event),
    Executed(Executed),
    /// An `nft` child of PolyWAN's ended, and whether it succeeded; the
    /// transactions it committed were forwarded before this (PK7-D15).
    Retired(u32, bool),
}

/// The Observer's sockets and channels.
pub struct Observer {
    pub routes: Subscription,
    pub nftables: nftables::Subscription,
    pub advertisements: mpsc::Receiver<Vec<crate::ra::Advertisement>>,
    pub dumper: Client,
    /// The `nft` children that ended (`nftctl::retirements`).
    pub retired: mpsc::UnboundedReceiver<(u32, bool)>,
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
    // A token is acknowledged at once only when no work precedes it: no
    // request queued and no retirement pending (IMPL-12, PK7-D28).
    macro_rules! take {
        ($r:expr, $idle:expr) => {
            match $r {
                Request::Token(t) if queued.is_empty() && $idle => t.ack(),
                r => queued.push_back(r),
            }
        };
    }
    // The kernel queued an `nft` child's notifications before its
    // acknowledgement, so before the child could end: they are forwarded
    // first, up to the marker, then its retirement; between the bounded
    // items the requests are taken, and the routing notifications
    // forwarded unless a dump runs (PK7-D14, PK7-D27).
    macro_rules! retire {
        ($pid:expr, $succeeded:expr, $routes:expr) => {{
            if let Err(e) = o.nftables.mark() {
                debug!("nftables marker: {e}; draining to the end");
            }
            loop {
                if forward_nftables(&mut o.nftables, &send).await? {
                    break;
                }
                if $routes {
                    forward_routes(&mut o.routes, &send).await?;
                }
                while let Ok(r) = requests.try_recv() {
                    take!(r, false);
                }
            }
            send(Observed::Retired($pid, $succeeded)).await?;
        }};
    }
    loop {
        // AS-86: a test build can stall the Observer between two items.
        crate::test_hooks::stall("observer").await;
        let request = match queued.pop_front() {
            Some(r) => Some(r),
            None => tokio::select! {
                biased;
                r = requests.recv() => match r {
                    Some(r) => Some(r),
                    None => return Ok(()),
                },
                // Before the notifications, which can stay ready: a pending
                // retirement holds back applications (PK7-D28).
                Some((pid, succeeded)) = o.retired.recv() => {
                    retire!(pid, succeeded, true);
                    None
                }
                // After an item of either subscription, one bounded item of
                // the other and the waiting advertisements: a stream on one
                // socket (a routing daemon's churn, a blocklist's set
                // elements) never starves the other (PK7-R2).
                n = o.routes.next() => {
                    let first = n.map_err(|e| format!("netlink subscription: {e}"))?;
                    let mut all = vec![first];
                    all.extend(o.routes.drain(BATCH).map_err(|e| format!("netlink subscription: {e}"))?.0);
                    forward(all, &send).await?;
                    forward_nftables(&mut o.nftables, &send).await?;
                    forward_advertisements(Vec::new(), &mut o.advertisements, &send).await?;
                    None
                }
                e = o.nftables.next() => {
                    let e = e.map_err(|e| format!("nftables subscription: {e}"))?;
                    send(Observed::Nftables(e)).await?;
                    forward_nftables(&mut o.nftables, &send).await?;
                    forward_routes(&mut o.routes, &send).await?;
                    forward_advertisements(Vec::new(), &mut o.advertisements, &send).await?;
                    None
                }
                Some(i) = o.advertisements.recv() => {
                    forward_advertisements(i, &mut o.advertisements, &send).await?;
                    None
                }
            },
        };
        let Some(r) = request else { continue };
        if let Request::Token(t) = r {
            // Behind the retirements already pending (PK7-D28).
            while let Ok((pid, succeeded)) = o.retired.try_recv() {
                retire!(pid, succeeded, true);
            }
            t.ack();
            continue;
        }
        // Everything already queued on the subscribed socket first (the
        // fence), up to the marker, in bounded items, with the nftables
        // notifications and the requests served between them.
        if let Err(e) = o.routes.mark() {
            debug!("netlink marker: {e}; draining to the end");
        }
        loop {
            if forward_routes(&mut o.routes, &send).await? {
                break;
            }
            forward_nftables(&mut o.nftables, &send).await?;
            while let Ok(r) = requests.try_recv() {
                take!(r, o.retired.is_empty());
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
                        // A retirement waits neither for the dump nor
                        // behind notifications that stay ready (PK7-D28).
                        Some((pid, succeeded)) = o.retired.recv() => retire!(pid, succeeded, false),
                        e = o.nftables.next() => {
                            let e = e.map_err(|e| format!("nftables subscription: {e}"))?;
                            send(Observed::Nftables(e)).await?;
                        }
                        Some(r) = requests.recv() => take!(r, o.retired.is_empty()),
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
            Request::Rules { absent } => {
                let v = dumping!(super::rules(&o.dumper, &absent));
                send(Observed::Rules(v)).await?;
            }
            Request::Fence(done) => send(Observed::Executed(done)).await?,
            Request::Token(t) => t.ack(),
        }
    }
}

/// Forwards `first` and the Router Advertisement reports waiting, up to
/// [`ADVERTISEMENTS`] of them, as one item.
async fn forward_advertisements<F, Fut>(
    mut first: Vec<crate::ra::Advertisement>,
    rx: &mut mpsc::Receiver<Vec<crate::ra::Advertisement>>,
    send: &F,
) -> Result<(), String>
where
    F: Fn(Observed) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    for _ in 0..ADVERTISEMENTS {
        let Ok(more) = rx.try_recv() else { break };
        first.extend(more);
    }
    if first.is_empty() {
        return Ok(());
    }
    send(Observed::RouterAdvertisements(first)).await
}

/// Forwards notifications in items of at most [`BATCH`].
/// Forwards up to [`BATCH`] queued routing notifications; whether the
/// marker was reached.
async fn forward_routes<F, Fut>(sub: &mut Subscription, send: &F) -> Result<bool, String>
where
    F: Fn(Observed) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let (chunk, done) = sub.drain(BATCH).map_err(|e| format!("netlink subscription: {e}"))?;
    forward(chunk, send).await?;
    Ok(done)
}

/// Forwards up to [`BATCH`] queued nftables notifications, one item each;
/// whether the marker was reached.
async fn forward_nftables<F, Fut>(sub: &mut nftables::Subscription, send: &F) -> Result<bool, String>
where
    F: Fn(Observed) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let (events, done) = sub.drain(BATCH).map_err(|e| format!("nftables subscription: {e}"))?;
    for e in events {
        send(Observed::Nftables(e)).await?;
    }
    Ok(done)
}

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
