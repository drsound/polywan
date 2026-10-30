//! The neighbour and forwarding-database subscription of FR-OFL-5's
//! trigger (design note 11 D6): its own socket on `RTNLGRP_NEIGH`, with a
//! receive buffer past `rmem_max` (Fable PK11-F7), so that neighbour churn
//! never overflows the routing subscription. It dumps the IPv4 and IPv6
//! neighbours and the bridges' forwarding databases after subscribing (a
//! change between both is in either), then forwards the notifications;
//! a lost notification, a failed dump or a broken socket is reported, and
//! the subscription starts again with a new dump.

use std::time::Duration;

use netlink_packet_route::neighbour::NeighbourMessage;
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use super::{Client, Message, Notification, Subscription};

/// `RTNLGRP_NEIGH`.
pub const GROUP: u32 = 3;

/// What the subscription forwards.
#[derive(Debug)]
pub enum Neighbours {
    /// A dump: fills the cache without retiring.
    Dump(Vec<RouteNetlinkMessage>),
    Notifications(Vec<RouteNetlinkMessage>),
    /// Notifications were lost, or the subscription failed (FR-OFL-9): a
    /// dump follows once it works again.
    Lost(String),
}

/// The most notifications forwarded at once.
const BATCH: usize = 256;

/// The wait before a failed subscription or dump is tried again.
const RETRY: Duration = Duration::from_secs(1);

/// Dumps the neighbours of both families and the forwarding databases.
async fn dump() -> Result<Vec<RouteNetlinkMessage>, String> {
    let client = Client::new().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for family in [AddressFamily::Unspec, AddressFamily::Bridge] {
        let mut m = NeighbourMessage::default();
        m.header.family = family;
        let d = client
            .dump(Message::Route(RouteNetlinkMessage::GetNeighbour(m)))
            .await
            .map_err(|e| e.to_string())?;
        if d.interrupted {
            return Err("the neighbour dump was interrupted".into());
        }
        out.extend(d.into_routing());
    }
    Ok(out)
}

/// Runs the subscription, forwarding through `send`; returns when `send`
/// fails (the State is gone).
pub async fn run<F, Fut>(receive_buffer: usize, send: F)
where
    F: Fn(Neighbours) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    loop {
        let mut sub = match Subscription::new(&[GROUP], receive_buffer) {
            Ok(s) => s,
            Err(e) => {
                if !send(Neighbours::Lost(format!("neighbour subscription: {e}"))).await {
                    return;
                }
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        match dump().await {
            Ok(d) => {
                if !send(Neighbours::Dump(d)).await {
                    return;
                }
            }
            Err(e) => {
                if !send(Neighbours::Lost(format!("neighbour dump: {e}"))).await {
                    return;
                }
                tokio::time::sleep(RETRY).await;
                continue;
            }
        }
        let lost = loop {
            let first = match sub.next().await {
                Ok(n) => n,
                Err(e) => break format!("neighbour subscription: {e}"),
            };
            let (more, _) = match sub.drain(BATCH) {
                Ok(m) => m,
                Err(e) => break format!("neighbour subscription: {e}"),
            };
            let mut batch = Vec::new();
            let mut overrun = false;
            for n in std::iter::once(first).chain(more) {
                match n {
                    Notification::Message {
                        message: Message::Route(m),
                        ..
                    } => batch.push(m),
                    Notification::Message { .. } => {}
                    Notification::Overrun => overrun = true,
                }
            }
            if !batch.is_empty() && !send(Neighbours::Notifications(batch)).await {
                return;
            }
            if overrun {
                break "neighbour notifications were lost (ENOBUFS)".to_owned();
            }
        };
        if !send(Neighbours::Lost(lost)).await {
            return;
        }
    }
}
