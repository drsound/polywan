//! Router Advertisements seen on arrival (FR-DISC-5). The kernel notifies
//! neither the refresh nor the shortening of an advertised router lifetime,
//! and `RTM_NEWPREFIX` covers only advertisements with prefix information
//! (M2 inventory D6). A raw ICMPv6 socket receives a copy of every
//! advertisement that reaches the host, with the receiving interface as the
//! scope of its link-local source. Each (interface, router) that sent
//! advertisements has one entry per window however many arrive, with the
//! latest router lifetime and its receipt time, so that the daemon
//! re-reads the tables of the interface's advertised default routes and
//! follows a retained gateway's validity (FR-DISC-3, PK12-D6). A window's
//! entries go as one report. A zero lifetime is reported at once, the
//! first of each interface in a window (later ones wait for the window's
//! report, at most 100 ms); the window's report then carries the latest
//! advertisement: a router that revokes and advertises again within one
//! window is not left revoked until its next advertisement. So a flood of
//! advertisements, whatever their sources and lifetimes, costs the daemon
//! at most two reports per interface per window (19h C1), and a State
//! that falls behind gets the reports waiting merged into one while the
//! listener keeps reading. Reception is
//! evidence of the advertisement only: the kernel's own acceptance is what
//! the routes show.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::io::IoSliceMut;
use std::net::Ipv6Addr;
use std::os::fd::AsRawFd;
use std::time::Duration;

use nix::sys::socket::{MsgFlags, SockaddrIn6, recvmsg};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

/// ICMPv6 type of a Router Advertisement.
const ROUTER_ADVERTISEMENT: u8 = 134;

/// The fixed part of a Router Advertisement (RFC 4861 §4.2).
const HEADER_LEN: usize = 16;

/// The window from an interface's first advertisement to its report: raw
/// sockets get their copy before the kernel processes it, and the
/// advertisements of the window are reported once.
const WINDOW: Duration = Duration::from_millis(100);

/// The routers one window reports at most per interface: a flood of
/// sources on a link cannot grow the listener's memory, nor crowd out the
/// routers of another interface (an uplink's beside a flooded downlink).
/// Beyond it, further routers of that interface in the window are dropped (their interfaces' tables are still
/// re-read through the pairs reported); a zero lifetime among them is
/// reported for its interface as an overflow, which ends the gateways
/// learnt from advertisements there (Codex PK12A-C16): a revocation is
/// never lost, and an on-link sender able to flood could forge one anyway.
const PAIRS: usize = 256;

/// An (interface, router)'s advertisements of one window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertisement {
    /// The receiving interface.
    pub ifindex: u32,
    /// The router: the advertisement's link-local source.
    pub router: Ipv6Addr,
    /// The latest advertisement's router lifetime, in seconds.
    pub lifetime_s: u16,
    /// When the latest was received, on `CLOCK_BOOTTIME` in milliseconds.
    pub received_ms: u64,
    /// The latest advertisement had a zero router lifetime.
    pub revoked: bool,
    /// A full window dropped advertisements of this interface with a zero
    /// lifetime, from routers not reported (`router` is then unspecified).
    pub overflow: bool,
}

/// The reports the channel to the Observer holds: beyond them, the
/// listener merges the reports waiting into one (`Outbox`) and keeps
/// reading.
pub const QUEUE: usize = 16;

/// How long a listener that cannot open or that failed waits before it
/// tries again (FR-DISC-5).
const RETRY: Duration = Duration::from_secs(30);

/// The listener, which reports advertisements on `tx`: it opens its socket, listens, and when the socket cannot
/// be opened or fails, says so on `inbox` (`ra_observation_unavailable`,
/// FR-DISC-5) and tries again every [`RETRY`]; it never ends.
pub fn spawn(tx: mpsc::Sender<Vec<Advertisement>>, inbox: mpsc::Sender<crate::inbox::Item>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut shown: Option<Option<String>> = None;
        loop {
            let error = match open() {
                Ok(fd) => {
                    if shown != Some(None) {
                        shown = Some(None);
                        let _ = inbox.send(crate::inbox::Item::Advertisements(None)).await;
                    }
                    listen(fd, tx.clone()).await;
                    "the socket stopped reporting".to_owned()
                }
                Err(e) => e.to_string(),
            };
            if shown.as_ref().is_none_or(|s| s.as_deref() != Some(error.as_str())) {
                shown = Some(Some(error.clone()));
                let _ = inbox.send(crate::inbox::Item::Advertisements(Some(error))).await;
            }
            tokio::time::sleep(crate::test_hooks::ra_retry(RETRY)).await;
        }
    })
}

/// The listener's socket.
fn open() -> io::Result<AsyncFd<Socket>> {
    crate::test_hooks::ra_socket()?;
    let s = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
    s.set_nonblocking(true)?;
    // Only advertisements reach the socket: other ICMPv6 messages, probe
    // replies and neighbour discovery included, are dropped in the kernel.
    s.attach_filter(&crate::probe::icmp_filter(false, ROUTER_ADVERTISEMENT))?;
    // The hop limit of each, which must be 255 (RFC 4861 §6.1.2): an
    // advertisement that crossed a router is not one.
    s.set_recv_hoplimit_v6(true)?;
    // Owned for the listener's life (RUSTSEC-2026-0386, see probe.rs).
    #[allow(deprecated)]
    AsyncFd::new(s)
}

/// One datagram: its fixed part, its source and its hop limit.
fn receive(s: &Socket, buf: &mut [u8; HEADER_LEN]) -> io::Result<(usize, Option<SockaddrIn6>, Option<i32>)> {
    let mut space = nix::cmsg_space!(nix::libc::c_int);
    let mut iov = [IoSliceMut::new(buf)];
    let m = recvmsg::<SockaddrIn6>(s.as_raw_fd(), &mut iov, Some(&mut space), MsgFlags::MSG_DONTWAIT)
        .map_err(io::Error::from)?;
    let hops = m.cmsgs().ok().into_iter().flatten().find_map(|c| match c {
        nix::sys::socket::ControlMessageOwned::Ipv6HopLimit(h) => Some(h),
        _ => None,
    });
    Ok((m.bytes, m.address, hops))
}

async fn listen(fd: AsyncFd<Socket>, tx: mpsc::Sender<Vec<Advertisement>>) {
    // Only the fixed part is read; the rest of the datagram is discarded.
    let mut buf = [0u8; HEADER_LEN];
    let mut window = Window::default();
    let mut due: Option<Instant> = None;
    let mut outbox = Outbox::default();
    loop {
        tokio::select! {
            ready = fd.readable() => {
                let Ok(mut guard) = ready else {
                    return;
                };
                let mut read = 0;
                // One receipt time per batch: the batch is read at once.
                let received_ms = crate::state::boottime_ms().unwrap_or(0);
                let mut now = Vec::new();
                // Every receipt counts towards the batch, a failed one too,
                // and only an emptied socket skips the yield (Mythos I10).
                let mut emptied = false;
                while read < crate::probe::BATCH {
                    let (len, from, hops) = match guard.try_io(|fd| receive(fd.get_ref(), &mut buf)) {
                        Ok(Ok(r)) => r,
                        Ok(Err(_)) => {
                            read += 1;
                            continue;
                        }
                        Err(_) => {
                            emptied = true;
                            break;
                        }
                    };
                    read += 1;
                    if let Some(a) = from.and_then(|from| advertisement(&buf[..len.min(HEADER_LEN)], &from, hops, received_ms)) {
                        // A revocation at once, unless the pair's latest
                        // advertisement of the window already revoked or
                        // its interface's first went already: the kernel
                        // deletes the route as it processes the
                        // advertisement (Fable PK12A-F17). The same channel
                        // keeps the order of the window's later report.
                        if window.add(a) {
                            now.push(a);
                        }
                        due.get_or_insert_with(|| Instant::now() + WINDOW);
                    }
                }
                drop(guard);
                if outbox.queue(&tx, now).is_err() {
                    return;
                }
                if !emptied {
                    tokio::task::yield_now().await;
                }
            }
            () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                due = None;
                if outbox.queue(&tx, window.take()).is_err() {
                    return;
                }
            }
            permit = tx.reserve(), if !outbox.is_empty() => {
                let Ok(permit) = permit else {
                    return;
                };
                permit.send(outbox.take());
            }
        }
    }
}

/// The reports the channel could not take yet, merged into one: the
/// listener keeps reading while the State is behind (Codex 19h-R1), so
/// that a revocation reaches the State rather than the socket's overflow.
/// Each pair's latest advertisement, and an interface's overflow, as a
/// window holds them; so bounded like a window, and an overflow merged
/// with later advertisements of its interface still ends the gateways
/// learnt there (the next advertisement learns its own again).
#[derive(Default)]
struct Outbox(Window);

/// The State's side of the channel is gone.
struct Closed;

impl Outbox {
    fn is_empty(&self) -> bool {
        self.0.pending.is_empty() && self.0.overflowed.is_empty()
    }

    /// Sends `report`, or merges it into the reports waiting, after which
    /// it goes: the channel keeps their order.
    fn queue(&mut self, tx: &mpsc::Sender<Vec<Advertisement>>, report: Vec<Advertisement>) -> Result<(), Closed> {
        if report.is_empty() {
            return Ok(());
        }
        let report = if self.is_empty() {
            match tx.try_send(report) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(Closed),
                Err(mpsc::error::TrySendError::Full(report)) => report,
            }
        } else {
            report
        };
        for a in report {
            if a.overflow {
                self.0.overflowed.insert(a.ifindex, a.received_ms);
            } else {
                coalesce(&mut self.0.pending, &mut self.0.overflowed, a);
            }
        }
        Ok(())
    }

    fn take(&mut self) -> Vec<Advertisement> {
        self.0.take()
    }
}

/// One window's advertisements.
#[derive(Default)]
struct Window {
    pending: BTreeMap<(u32, Ipv6Addr), Advertisement>,
    /// Interfaces whose dropped advertisements had a zero lifetime: bounded
    /// by the host's interfaces (the receiving interface is the scope).
    overflowed: BTreeMap<u32, u64>,
    /// Interfaces whose revocation went at once in this window.
    immediate: BTreeSet<u32>,
}

impl Window {
    /// Adds `a`; whether it is a revocation to report at once: the first
    /// of its interface in the window.
    fn add(&mut self, a: Advertisement) -> bool {
        coalesce(&mut self.pending, &mut self.overflowed, a) && self.immediate.insert(a.ifindex)
    }

    /// The window's report: each pair's latest advertisement, then an
    /// overflow for each interface that dropped a revocation.
    fn take(&mut self) -> Vec<Advertisement> {
        self.immediate.clear();
        let mut report: Vec<Advertisement> = std::mem::take(&mut self.pending).into_values().collect();
        report.extend(
            std::mem::take(&mut self.overflowed)
                .into_iter()
                .map(|(ifindex, received_ms)| Advertisement {
                    ifindex,
                    router: Ipv6Addr::UNSPECIFIED,
                    lifetime_s: 0,
                    received_ms,
                    revoked: true,
                    overflow: true,
                }),
        );
        report
    }
}

/// Adds `a` to the window's reports as the pair's latest advertisement;
/// one a full window cannot hold, as an overflow of its interface when it
/// revokes. Returns whether `a` revokes after a pair's advertisement that
/// did not (or as its first), which is reported at once too.
fn coalesce(
    pending: &mut BTreeMap<(u32, Ipv6Addr), Advertisement>,
    overflowed: &mut BTreeMap<u32, u64>,
    a: Advertisement,
) -> bool {
    let on_interface = (a.ifindex, Ipv6Addr::UNSPECIFIED)..=(a.ifindex, Ipv6Addr::from(u128::MAX));
    let full = pending.range(on_interface).count() >= PAIRS;
    match pending.get_mut(&(a.ifindex, a.router)) {
        Some(p) => {
            let first = a.revoked && !p.revoked;
            *p = a;
            first
        }
        None if !full => {
            pending.insert((a.ifindex, a.router), a);
            a.revoked
        }
        None => {
            if a.revoked {
                overflowed.insert(a.ifindex, a.received_ms);
            }
            false
        }
    }
}

/// A Router Advertisement, as RFC 4861 §6.1.2 validates it: hop limit 255,
/// a link-local source (the kernel accepts no other; its scope is the
/// receiving interface), code 0, at least the fixed part.
pub(crate) fn advertisement(
    packet: &[u8],
    from: &SockaddrIn6,
    hops: Option<i32>,
    received_ms: u64,
) -> Option<Advertisement> {
    let router = from.ip();
    if packet.len() < HEADER_LEN
        || packet[0] != ROUTER_ADVERTISEMENT
        || packet[1] != 0
        || hops != Some(255)
        || !router.is_unicast_link_local()
        || from.scope_id() == 0
    {
        return None;
    }
    let lifetime_s = u16::from_be_bytes([packet[6], packet[7]]);
    Some(Advertisement {
        ifindex: from.scope_id(),
        router,
        lifetime_s,
        received_ms,
        revoked: lifetime_s == 0,
        overflow: false,
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV6;

    use super::*;

    fn from(router: Ipv6Addr, scope: u32) -> SockaddrIn6 {
        SockaddrIn6::from(SocketAddrV6::new(router, 0, 0, scope))
    }

    fn ll() -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)
    }

    fn ra(lifetime: u16) -> [u8; HEADER_LEN] {
        let mut ra = [0u8; HEADER_LEN];
        ra[0] = ROUTER_ADVERTISEMENT;
        ra[6..8].copy_from_slice(&lifetime.to_be_bytes());
        ra
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        crate::fuzzing::seed("network", "ra", Some(2), &ra(1800));
    }

    #[test]
    fn advertisements_are_validated_and_carry_router_and_lifetime() {
        let a = advertisement(&ra(1800), &from(ll(), 7), Some(255), 42).unwrap();
        assert_eq!(
            (a.ifindex, a.router, a.lifetime_s, a.received_ms, a.revoked),
            (7, ll(), 1800, 42, false)
        );
        assert!(advertisement(&ra(0), &from(ll(), 7), Some(255), 42).unwrap().revoked);
        // Neighbour discovery, another code, a truncated advertisement, no
        // scope, a hop limit below 255 or unknown, a global source.
        let mut ns = ra(1800);
        ns[0] = 135;
        assert_eq!(advertisement(&ns, &from(ll(), 7), Some(255), 0), None);
        let mut code = ra(1800);
        code[1] = 1;
        assert_eq!(advertisement(&code, &from(ll(), 7), Some(255), 0), None);
        assert_eq!(advertisement(&ra(1800)[..8], &from(ll(), 7), Some(255), 0), None);
        assert_eq!(advertisement(&ra(1800), &from(ll(), 0), Some(255), 0), None);
        assert_eq!(advertisement(&ra(1800), &from(ll(), 7), Some(254), 0), None);
        assert_eq!(advertisement(&ra(1800), &from(ll(), 7), None, 0), None);
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        assert_eq!(advertisement(&ra(1800), &from(global, 7), Some(255), 0), None);
    }

    #[test]
    fn a_window_keeps_the_latest_advertisement_and_sends_revocations_at_once() {
        let mut pending = BTreeMap::new();
        let a = |lifetime_s, received_ms| Advertisement {
            ifindex: 7,
            router: ll(),
            lifetime_s,
            received_ms,
            revoked: lifetime_s == 0,
            overflow: false,
        };
        let mut over = BTreeMap::new();
        assert!(!coalesce(&mut pending, &mut over, a(1800, 1)));
        assert!(coalesce(&mut pending, &mut over, a(0, 2)), "a revocation at once");
        assert!(
            !coalesce(&mut pending, &mut over, a(0, 3)),
            "a repeated revocation is not"
        );
        assert!(!coalesce(&mut pending, &mut over, a(600, 3)));
        let got = pending[&(7, ll())];
        // Revoked and advertised again: the report carries the advertisement.
        assert_eq!((got.lifetime_s, got.received_ms, got.revoked), (600, 3, false));
        // A revocation after it is sent at once again.
        assert!(coalesce(&mut pending, &mut over, a(0, 4)), "a new revocation at once");
        // Bounded: further routers of a full window are dropped.
        for i in 0..PAIRS as u16 + 10 {
            coalesce(
                &mut pending,
                &mut over,
                Advertisement {
                    router: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 1, i),
                    ..a(1800, 4)
                },
            );
        }
        assert_eq!(pending.len(), PAIRS);
        assert!(pending[&(7, ll())].revoked);
        assert!(over.is_empty(), "no revocation dropped");
        // A revocation a full window cannot hold: its interface overflows.
        coalesce(
            &mut pending,
            &mut over,
            Advertisement {
                router: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 2, 1),
                ..a(0, 5)
            },
        );
        assert_eq!(over.get(&7), Some(&5));
        // Per interface: another interface's router still fits.
        let other = Advertisement {
            ifindex: 8,
            ..a(1800, 6)
        };
        coalesce(&mut pending, &mut over, other);
        assert_eq!(
            pending.get(&(8, ll())),
            Some(&other),
            "a flooded interface crowds out no other"
        );
    }

    #[test]
    fn a_window_reports_one_revocation_per_interface_at_once() {
        let a = |ifindex, last, lifetime_s| Advertisement {
            ifindex,
            router: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
            lifetime_s,
            received_ms: 1,
            revoked: lifetime_s == 0,
            overflow: false,
        };
        let mut w = Window::default();
        assert!(w.add(a(7, 1, 0)), "the interface's first revocation at once");
        assert!(!w.add(a(7, 2, 0)), "another router's waits for the window");
        assert!(!w.add(a(7, 1, 1800)));
        assert!(!w.add(a(7, 1, 0)), "nor a router revoking again");
        assert!(w.add(a(8, 1, 0)), "another interface's first at once");
        let report = w.take();
        assert_eq!(
            report
                .iter()
                .map(|r| (r.ifindex, r.router, r.revoked))
                .collect::<Vec<_>>(),
            vec![
                (7, a(7, 1, 0).router, true),
                (7, a(7, 2, 0).router, true),
                (8, a(8, 1, 0).router, true)
            ],
            "the window's report carries every pair's latest"
        );
        assert!(w.take().is_empty());
        assert!(w.add(a(7, 2, 0)), "a new window reports at once again");
    }

    #[test]
    fn reports_the_channel_cannot_take_wait_merged_and_keep_their_revocations() {
        let a = |last, lifetime_s| Advertisement {
            ifindex: 7,
            router: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
            lifetime_s,
            received_ms: 1,
            revoked: lifetime_s == 0,
            overflow: false,
        };
        let overflow = Advertisement {
            router: Ipv6Addr::UNSPECIFIED,
            overflow: true,
            ..a(0, 0)
        };
        let (tx, mut rx) = mpsc::channel(1);
        let mut o = Outbox::default();
        assert!(o.queue(&tx, vec![a(1, 1800)]).is_ok());
        assert!(o.is_empty(), "sent while the channel has room");
        assert!(o.queue(&tx, vec![a(2, 0)]).is_ok());
        assert!(o.queue(&tx, vec![a(3, 1800), overflow]).is_ok());
        assert!(o.queue(&tx, vec![a(3, 600)]).is_ok());
        assert!(o.queue(&tx, Vec::new()).is_ok());
        assert_eq!(rx.try_recv().ok(), Some(vec![a(1, 1800)]));
        assert!(rx.try_recv().is_err(), "the rest waits in the listener");
        assert_eq!(
            o.take(),
            vec![a(2, 0), a(3, 600), overflow],
            "the revocation and the overflow kept, each pair's latest"
        );
        assert!(o.is_empty());
        drop(rx);
        assert!(
            o.queue(&tx, vec![a(1, 0)]).is_err(),
            "a closed channel ends the listener"
        );
    }
}
