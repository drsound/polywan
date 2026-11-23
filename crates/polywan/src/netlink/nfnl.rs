//! nfnetlink plumbing shared by ctnetlink ([`super::conntrack`]) and the
//! nf_tables dumps ([`super::nftables`]): the `NETLINK_NETFILTER` request
//! socket, the deadline-bound receive, the request with its `nfgenmsg`,
//! the acknowledgements' and dumps' statuses, and the walk of a dump's
//! datagram past its terminal messages.

use std::io;

use tokio::time::Instant;

use netlink_packet_core::{NLM_F_DUMP_INTR, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN};
use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{AsyncSocket, AsyncSocketExt, TokioSocket};

use super::raw::{self, Malformed, Part};
use super::{KernelError, parse_extack};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Io(String),
    Kernel(KernelError),
    /// `NLM_F_DUMP_INTR`: the enumeration may have missed entries.
    Interrupted,
    Malformed(&'static str),
    TimedOut,
    /// More requests than one batch, or a label bit outside PolyWAN's.
    Refused(&'static str),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e.to_string())
    }
}

impl From<Malformed> for Error {
    fn from(m: Malformed) -> Error {
        Error::Malformed(m.0)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Kernel(e) => write!(f, "{e}"),
            Error::Interrupted => write!(f, "the dump was interrupted"),
            Error::Malformed(what) => write!(f, "malformed answer ({what})"),
            Error::TimedOut => write!(f, "no answer in time"),
            Error::Refused(why) => write!(f, "{why}"),
        }
    }
}

/// A request of nfnetlink's `subsystem`: header, `nfgenmsg`, attributes.
pub(super) fn nfnetlink_message(subsystem: u16, kind: u16, flags: u16, seq: u32, family: u8, attrs: &[u8]) -> Vec<u8> {
    raw::message((subsystem << 8) | kind, flags, seq, [family, 0, 0, 0], attrs)
}

/// Hands each message of a datagram to `each` in order, so that the
/// messages before a malformed one are kept (PK10-D23); bytes after the
/// last message are malformed too.
pub(super) fn each_part<'a>(
    datagram: &'a [u8],
    mut each: impl FnMut(Part<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    for p in raw::parts(datagram, true) {
        each(p?)?;
    }
    Ok(())
}

/// Hands each message of one datagram of the dump of `seq` to `each`,
/// after the dump's own: in this order, another request's messages and
/// those after the dump's end are skipped, `NLM_F_DUMP_INTR` fails it,
/// `NLMSG_DONE` ends it (`done`) or fails it with the kernel's error, an
/// `NLMSG_ERROR` fails it (a dump asks for no acknowledgement: only an
/// error ends it), and so does an `NLMSG_OVERRUN`.
pub(super) fn each_dump_part<'a>(
    datagram: &'a [u8],
    seq: u32,
    done: &mut bool,
    mut each: impl FnMut(Part<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    each_part(datagram, |p| {
        if p.seq != seq || *done {
            return Ok(());
        }
        if p.flags & NLM_F_DUMP_INTR != 0 {
            return Err(Error::Interrupted);
        }
        match p.kind {
            NLMSG_DONE => match done_error(p.payload)? {
                None => *done = true,
                Some(e) => return Err(Error::Kernel(e)),
            },
            NLMSG_ERROR => {
                return Err(match ack_error(p.payload)? {
                    Some(e) => Error::Kernel(e),
                    None => Error::Malformed("an acknowledgement in a dump"),
                });
            }
            NLMSG_OVERRUN => return Err(Error::Io("receive buffer overrun".into())),
            _ => each(p)?,
        }
        Ok(())
    })
}

fn status(payload: &[u8]) -> Result<i32, Error> {
    raw::status(payload).ok_or(Error::Malformed("error message"))
}

/// An `NLMSG_ERROR`'s errno, with the extended acknowledgement's message
/// after the echoed request header (`NETLINK_CAP_ACK`).
pub(super) fn ack_error(payload: &[u8]) -> Result<Option<KernelError>, Error> {
    let code = status(payload)?;
    Ok((code != 0).then(|| KernelError {
        errno: code.wrapping_neg(),
        extack: parse_extack(&payload[4..]),
    }))
}

/// An `NLMSG_DONE`'s status, whose extended acknowledgement follows it
/// directly.
pub(super) fn done_error(payload: &[u8]) -> Result<Option<KernelError>, Error> {
    let code = status(payload)?;
    Ok((code != 0).then(|| KernelError {
        errno: code.wrapping_neg(),
        extack: super::extack_at(payload, 4),
    }))
}

pub(super) fn socket() -> Result<TokioSocket, Error> {
    let mut socket = TokioSocket::new(NETLINK_NETFILTER)?;
    let s = socket.socket_mut();
    s.bind_auto()?;
    s.set_ext_ack(true)?;
    s.set_cap_ack(true)?;
    Ok(socket)
}

/// The next datagram before `deadline`; past it, none, even one already
/// queued (PK10-D22: a ready receive would win over the timer).
pub(super) async fn recv(socket: &mut TokioSocket, deadline: Instant) -> Result<Vec<u8>, Error> {
    if Instant::now() >= deadline {
        return Err(Error::TimedOut);
    }
    match tokio::time::timeout_at(deadline, socket.recv_from_full()).await {
        Ok(r) => Ok(r?.0),
        Err(_) => Err(Error::TimedOut),
    }
}
