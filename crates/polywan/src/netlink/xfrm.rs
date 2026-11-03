//! The IPsec subscription of FR-OFL-5's trigger: a `NETLINK_XFRM` socket on
//! the policy and security-association groups. Packets routed into an
//! IPsec policy leave no offload evidence (FR-OFL-4), but evidence recorded
//! before a policy appeared would re-admit a connection the kernel tore
//! down at the policy's routing change, and with NAT before IPsec the
//! flowtable would then send it in cleartext (measured on 6.1, design note
//! 11c): every policy or association change, and every loss of
//! notifications, retires, which empties the evidence. Nothing is decoded:
//! any message counts. The socket's creation loads `xfrm_user` when it is a
//! module; a kernel without it (`EPROTONOSUPPORT`) has no IPsec netlink
//! interface to follow, which is reported once. The State runs it only
//! while offload can be active, and installs no offload object before it
//! answered.

use std::io;
use std::time::Duration;

use netlink_sys::protocols::NETLINK_XFRM;
use netlink_sys::{AsyncSocket, AsyncSocketExt};

/// `XFRMNLGRP_SA` and `XFRMNLGRP_POLICY` (`linux/xfrm.h`).
const GROUPS: [u32; 2] = [3, 4];

/// `ENOBUFS`: the receive buffer overflowed.
const ENOBUFS: i32 = 105;

/// `EPROTONOSUPPORT`: no `xfrm_user` in this kernel.
const EPROTONOSUPPORT: i32 = 93;

/// `MSG_DONTWAIT` (Linux).
const MSG_DONTWAIT: i32 = 0x40;

/// The pause before a failed subscription is opened again.
const RETRY: Duration = Duration::from_secs(5);

/// What the subscription forwards.
#[derive(Debug, PartialEq, Eq)]
pub enum Xfrm {
    /// Subscribed: changes from now on are forwarded.
    Bound,
    /// This kernel has no IPsec netlink interface: nothing to follow.
    Unavailable,
    /// A policy or an association changed, notifications were lost, or the
    /// subscription failed and is opened again (a change meanwhile is
    /// covered by this one).
    Changed,
}

fn open(receive_buffer: usize) -> io::Result<netlink_sys::TokioSocket> {
    let mut socket = netlink_sys::TokioSocket::new(NETLINK_XFRM)?;
    let s = socket.socket_mut();
    s.bind_auto()?;
    super::set_receive_buffer(s, receive_buffer)?;
    for g in GROUPS {
        s.add_membership(g)?;
    }
    Ok(socket)
}

/// Empties the socket without waiting; an error other than `ENOBUFS` (a
/// loss, which the caller's [`Xfrm::Changed`] covers) ends the
/// subscription.
fn drain(socket: &netlink_sys::TokioSocket, buf: &mut [u8]) -> io::Result<()> {
    loop {
        match socket.socket_ref().recv(&mut &mut buf[..], MSG_DONTWAIT) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Runs the subscription, forwarding through `send`; returns when `send`
/// fails (the State is gone) or the kernel has no IPsec netlink interface.
pub async fn run<F, Fut>(receive_buffer: usize, send: F)
where
    F: Fn(Xfrm) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut buf = vec![0u8; 64 << 10].into_boxed_slice();
    let mut bound_once = false;
    let mut failing = false;
    loop {
        let socket = match open(receive_buffer) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(EPROTONOSUPPORT) => {
                tracing::debug!("no IPsec netlink interface (xfrm_user): IPsec changes are not followed");
                send(Xfrm::Unavailable).await;
                return;
            }
            Err(e) => {
                if !std::mem::replace(&mut failing, true) {
                    tracing::warn!("IPsec subscription: {e}: offload waits for it, tried again every {RETRY:?}");
                }
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        failing = false;
        // A change while the socket was closed is covered by a retirement.
        let first = if bound_once { Xfrm::Changed } else { Xfrm::Bound };
        bound_once = true;
        if !send(first).await {
            return;
        }
        loop {
            let ended = match socket.recv_from_full().await {
                Ok(_) => drain(&socket, &mut buf).err(),
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => drain(&socket, &mut buf).err(),
                Err(e) => Some(e),
            };
            if !send(Xfrm::Changed).await {
                return;
            }
            if let Some(e) = ended {
                tracing::warn!("IPsec subscription: {e}: opened again in {RETRY:?}");
                break;
            }
        }
        tokio::time::sleep(RETRY).await;
    }
}

/// A running subscription, ended when dropped.
pub struct Handle {
    /// Tells its messages from those of a subscription ended before.
    pub generation: u64,
    _task: crate::probe::AbortOnDrop,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").field("generation", &self.generation).finish()
    }
}

impl Handle {
    /// Starts [`run`] on `runtime`.
    pub fn spawn<F, Fut>(runtime: &tokio::runtime::Handle, receive_buffer: usize, generation: u64, send: F) -> Handle
    where
        F: Fn(Xfrm) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = bool> + Send + 'static,
    {
        Handle {
            generation,
            _task: crate::probe::AbortOnDrop(runtime.spawn(run(receive_buffer, send))),
        }
    }
}
