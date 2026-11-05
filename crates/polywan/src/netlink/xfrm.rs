//! The IPsec subscription of FR-OFL-5's trigger: a `NETLINK_XFRM` socket on
//! the policy, security-association, expiry and migration groups. Packets routed into an
//! IPsec policy leave no offload evidence (FR-OFL-4), but evidence recorded
//! before a policy appeared would re-admit a connection the kernel tore
//! down at the policy's routing change, and with NAT before IPsec the
//! flowtable would then send it in cleartext (measured on 6.1, design note
//! 11c): every policy or association change, and every loss of
//! notifications, retires, which empties the evidence. Nothing is decoded:
//! any message counts. The socket's creation loads `xfrm_user` when it is a
//! module; a kernel without it (`EPROTONOSUPPORT`) has no IPsec netlink
//! interface to follow, which is reported once (and, with the older PF_KEY
//! interface present, warned about by the State: night decision 28). The State runs it only
//! while offload can be active, and installs no offload object before it
//! answered.

use std::io;
use std::time::Duration;

use netlink_sys::protocols::NETLINK_XFRM;
use netlink_sys::{AsyncSocket, AsyncSocketExt};

/// `XFRMNLGRP_EXPIRE`, `XFRMNLGRP_SA`, `XFRMNLGRP_POLICY` and
/// `XFRMNLGRP_MIGRATE` (`linux/xfrm.h`): a policy or an association that
/// expires is deleted with a message to the expiry group only
/// (`xfrm_exp_policy_notify`, `xfrm_exp_state_notify`), a migration goes to
/// its own (Codex PK11B-T80).
const GROUPS: [u32; 4] = [2, 3, 4, 7];

/// The datagrams read at most before a change is forwarded: any message
/// counts, and a sustained flow of them must neither delay the retirement
/// nor hold an executor thread (Codex PK11B-T79).
const DRAIN: usize = 64;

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
    /// subscription was opened again after [`Xfrm::Lost`] (a change
    /// meanwhile is covered by this one).
    Changed,
    /// The subscription failed: changes are not followed until it is
    /// opened again, so offload installs nothing meanwhile (Codex
    /// PK11B-T78).
    Lost,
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

/// Reads what is queued without waiting, at most [`DRAIN`] datagrams (the
/// rest wakes the next receive at once); an error other than `ENOBUFS` (a
/// loss, which the caller's [`Xfrm::Changed`] covers) ends the
/// subscription.
fn drain(socket: &netlink_sys::TokioSocket, buf: &mut [u8]) -> io::Result<()> {
    for _ in 0..DRAIN {
        match socket.socket_ref().recv(&mut &mut buf[..], MSG_DONTWAIT) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether this kernel has the IPsec netlink interface, for online
/// `check-config` (night decision 28): only `EPROTONOSUPPORT` says it has
/// not; like the subscription's, the socket's creation loads `xfrm_user`
/// when it is a module.
pub fn available() -> bool {
    netlink_sys::Socket::new(NETLINK_XFRM).map_or_else(|e| e.raw_os_error() != Some(EPROTONOSUPPORT), |_| true)
}

/// The older PF_KEY interface's presence (`af_key`, night decision 28):
/// its policies are possible, not known to exist.
pub fn pfkey_present() -> bool {
    std::path::Path::new("/proc/net/pfkey").exists()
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
            // An overrun (`ENOBUFS`) is drained like a notification.
            let ended = match socket.recv_from_full().await {
                Err(e) if e.raw_os_error() != Some(ENOBUFS) => Some(e),
                _ => drain(&socket, &mut buf).err(),
            };
            if let Some(e) = ended {
                tracing::warn!("IPsec subscription: {e}: offload waits for it, opened again in {RETRY:?}");
                if !send(Xfrm::Lost).await {
                    return;
                }
                break;
            }
            if !send(Xfrm::Changed).await {
                return;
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
